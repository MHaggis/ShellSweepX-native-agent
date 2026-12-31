"""Static, read-only evaluation of a curated research benchmark. No sample is extracted, imported, rendered, executed, or logged."""
import argparse, hashlib, json, pathlib, stat, zipfile
import joblib
import numpy as np

P=argparse.ArgumentParser()
P.add_argument("mode",choices=("legacy","modern"))
a=P.parse_args()
LIMIT=1024*1024
ROOT=pathlib.Path("/benchmark/benchmark.zip")
assert ROOT.stat().st_size==17530398
if a.mode=="legacy":
    base=pathlib.Path("/legacy")
    expected={"model.pkl":"8bc37087c7ff2a3a31ade8dd9dfe163a0fa088152b200214af3a9cb3223302ce","vectorizer.pkl":"4c440bf28f2778df48268327d8a744a213d2067e452d2625404c2a9072cf1675"}
    for name,digest in expected.items():
        assert hashlib.sha256((base/name).read_bytes()).hexdigest()==digest
    model=joblib.load(base/"model.pkl")
    vec=joblib.load(base/"vectorizer.pkl")
else:
    from model_artifacts import load_verified_models
    base=pathlib.Path("/candidate")
    model,vec=load_verified_models(base,hashlib.sha256((base/"model_manifest.json").read_bytes()).hexdigest())
assert model.classes_.tolist()==[0,1]
counts={"normal":0,"webshell":0}
skip={str(i):{"oversize":0,"invalid_utf8":0,"empty":0,"duplicate":0} for i in (0,1)}
seen={}
rows=[]
batch=[]
def flush():
    if not batch:return
    inputs=[b[2] for b in batch]
    x=vec.transform(inputs)
    probs=model.predict_proba(x)[:,1]
    preds=model.predict(x)
    assert np.isfinite(probs).all()
    rows.extend([[digest,label,float(prob),int(pred)] for (digest,label,_),prob,pred in zip(batch,probs,preds)])
    batch.clear()

with zipfile.ZipFile(ROOT) as z:
    infos=z.infolist()
    assert len(infos)==1988 and sum(i.file_size for i in infos)<64*1024*1024
    for info in sorted(infos,key=lambda x:x.filename):
        seg=info.filename.split("/")
        if len(seg)!=3 or seg[0]!="cleaned_dataset" or seg[1] not in counts or not seg[2].lower().endswith(".php"):continue
        assert seg[2] not in (".","..") and not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
        label=int(seg[1]=="webshell")
        counts[seg[1]]+=1
        if info.file_size>LIMIT:skip[str(label)]["oversize"]+=1;continue
        with z.open(info,"r") as f: data=f.read(LIMIT+1)
        assert len(data)==info.file_size and len(data)<=LIMIT
        digest=hashlib.sha256(data).hexdigest()
        if digest in seen:
            assert seen[digest]==label, "conflicting labels on identical bytes"
            skip[str(label)]["duplicate"]+=1;continue
        seen[digest]=label
        if not data:skip[str(label)]["empty"]+=1;continue
        try: s=data.decode("utf-8",errors="strict")
        except UnicodeDecodeError:skip[str(label)]["invalid_utf8"]+=1;continue
        batch.append((digest,label,s))
        if len(batch)>=32:flush()
    flush()
assert counts=={"normal":992,"webshell":989}
assert len(rows)>1000 and {r[1] for r in rows}=={0,1}
print(json.dumps({"source_counts":counts,"skipped":skip,"rows":rows,"archive_sha256":hashlib.sha256(ROOT.read_bytes()).hexdigest()},allow_nan=False,separators=(",",":")))
