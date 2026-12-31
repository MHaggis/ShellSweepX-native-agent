"""Offline PHP-only classifier comparison; no sample content, file names, per-item scores, or model artifacts leave the sandbox."""
import hashlib, json, pathlib, stat, zipfile
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix
from model_artifacts import load_verified_models
from train_model import STOP_WORDS, runtime_versions

source=pathlib.Path("/benchmark/benchmark.zip")
assert source.stat().st_size==17530398
assert hashlib.sha256(source.read_bytes()).hexdigest()=="4497583a9dea401ce80a65131bae43f8a923cdf12a7ddcf735ba271afbf2f38d"
corpus={}
counts=[0,0]; skips=[0,0]
with zipfile.ZipFile(source) as z:
    assert len(z.infolist())==1988 and sum(i.file_size for i in z.infolist())<64*1024*1024
    for info in z.infolist():
        seg=info.filename.split("/")
        if len(seg)!=3 or seg[0]!="cleaned_dataset" or seg[1] not in ("normal","webshell") or not seg[2].lower().endswith(".php"):continue
        y=int(seg[1]=="webshell"); counts[y]+=1
        assert not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
        if not 0<info.file_size<=1024*1024:skips[y]+=1;continue
        with z.open(info) as f:b=f.read(1024*1024+1)
        assert len(b)==info.file_size
        sha=hashlib.sha256(b).hexdigest()
        if sha in corpus:
            assert corpus[sha][0]==y
            skips[y]+=1;continue
        try:text=b.decode("utf-8",errors="strict")
        except UnicodeDecodeError:skips[y]+=1;continue
        corpus[sha]=(y,text)
assert counts==[992,989] and len(corpus)==1980
ordered=[corpus[k] for k in sorted(corpus)]
labels=np.array([x[0] for x in ordered]); docs=[x[1] for x in ordered]
idx=np.arange(len(docs))
train,remaining=train_test_split(idx,test_size=.4,random_state=20261231,stratify=labels)
val,test=train_test_split(remaining,test_size=.5,random_state=20270101,stratify=labels[remaining])
assert not(set(train)&set(val) or set(train)&set(test) or set(val)&set(test))
def d(indices):return [docs[i] for i in indices]
def count(indices):return {"benign":int((labels[indices]==0).sum()),"webshell":int((labels[indices]==1).sum())}
def metrics(y,p,t):
    tn,fp,fn,tp=map(int,confusion_matrix(y,(p>=t).astype(int),labels=[0,1]).ravel())
    return {"tp":tp,"tn":tn,"fp":fp,"fn":fn,"recall":tp/(tp+fn),"false_positive_rate":fp/(fp+tn),"precision":tp/(tp+fp) if tp+fp else None,"f1":2*tp/(2*tp+fp+fn),"roc_auc":float(roc_auc_score(y,p)),"average_precision":float(average_precision_score(y,p))}
def calibrate(y,p,target=.10):
    # Pick only on validation labels: maximize recall subject to the fixed FPR cap.
    candidates=np.r_[np.unique(p),np.nextafter(1.0,2.0)]
    best=None
    for t in candidates:
        pred=p>=t
        fpr=float(pred[y==0].mean()); recall=float(pred[y==1].mean())
        if fpr<=target:
            key=(recall,-fpr,float(t))
            if best is None or key>best[0]:best=(key,float(t))
    assert best is not None
    return best[1]
root=pathlib.Path("/candidate")
baseline,base_vec=load_verified_models(root,hashlib.sha256((root/"model_manifest.json").read_bytes()).hexdigest())
v=TfidfVectorizer(max_features=5000,stop_words=STOP_WORDS)
m=LogisticRegression(max_iter=1000,random_state=20261231)
m.fit(v.fit_transform(d(train)),labels[train])
out={"purpose":"PHP-only experiment; no deployment","versions":runtime_versions(),"dataset_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"split":{"training":count(train),"validation":count(val),"test":count(test)},"skips":{"benign":skips[0],"webshell":skips[1]},"calibration_validation_fpr_target":0.10,"results":{}}
for name,model,vec in (("original_migrated",baseline,base_vec),("php_only_challenger",m,v)):
    pv=model.predict_proba(vec.transform(d(val)))[:,1]
    pt=model.predict_proba(vec.transform(d(test)))[:,1]
    assert np.isfinite(pv).all() and np.isfinite(pt).all()
    threshold=calibrate(labels[val],pv)
    out["results"][name]={"default_threshold_test":metrics(labels[test],pt,.5),"validation_calibrated_test":metrics(labels[test],pt,threshold),"calibration_validation":metrics(labels[val],pv,threshold)}
# Freeze both fitted models and calibration decisions before this separate, clean-only corpus.
external=json.loads(pathlib.Path("/app/migration/php_benign_manifest.json").read_text())
assert len(external)==128
groups={}; matches=0
for record in external:
    digest=record["sha256"]
    assert len(digest)==64 and all(c in "0123456789abcdef" for c in digest)
    data=(pathlib.Path("/clean")/(digest+".txt")).read_bytes()
    assert hashlib.sha256(data).hexdigest()==digest
    if digest in corpus:
        matches+=1;continue
    groups.setdefault(record["family"],[]).append(data.decode("utf-8",errors="strict"))
out["external_benign"]={"excluded_exact_benchmark_overlap":matches,"families":{k:len(vv) for k,vv in groups.items()},"models":{}}
for name,model,vec in (("original_migrated",baseline,base_vec),("php_only_challenger",m,v)):
    threshold=calibrate(labels[val],model.predict_proba(vec.transform(d(val)))[:,1])
    stats={}
    for family,files in groups.items():
        probs=model.predict_proba(vec.transform(files))[:,1]
        stats[family]={"count":len(files),"default_fp":int((probs>=.5).sum()),"calibrated_fp":int((probs>=threshold).sum())}
    total=sum(x["count"] for x in stats.values())
    assert total>0
    out["external_benign"]["models"][name]={"families":stats,"count":total,"default_fp":sum(x["default_fp"] for x in stats.values()),"default_fpr":sum(x["default_fp"] for x in stats.values())/total,"calibrated_fp":sum(x["calibrated_fp"] for x in stats.values()),"calibrated_fpr":sum(x["calibrated_fp"] for x in stats.values())/total}
out["caveat"]="Retrospective split of a single 2021 PHP benchmark; exact duplicates excluded, authors' opcode deduplication, but source-family/near-duplicate separation and baseline training overlap are unknown. External clean projects test only benign generalization; no new malicious recall estimate. Exact overlap with all benchmark files excluded, near-duplicate and baseline training overlap unknown. No ASP/JSP/ASPX claims, no full-pipeline claim; candidate is experimental only."
print(json.dumps(out,indent=2,allow_nan=False))
