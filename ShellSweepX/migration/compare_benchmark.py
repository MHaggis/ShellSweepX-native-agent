"""Compare two static model runs; publish only aggregate metrics, never source, names or per-file scores."""
import json, pathlib, sys, math
old=json.loads(pathlib.Path(sys.argv[1]).read_text())
new=json.loads(pathlib.Path(sys.argv[2]).read_text())
assert old["source_counts"]==new["source_counts"] and old["skipped"]==new["skipped"] and old["archive_sha256"]==new["archive_sha256"]
assert len(old["rows"])==len(new["rows"])
assert all(a[:2]==b[:2] for a,b in zip(old["rows"],new["rows"]))
def metrics(rows):
    tp=sum(r[1]==1 and r[3]==1 for r in rows)
    tn=sum(r[1]==0 and r[3]==0 for r in rows)
    fp=sum(r[1]==0 and r[3]==1 for r in rows)
    fn=sum(r[1]==1 and r[3]==0 for r in rows)
    div=lambda a,b: a/b if b else None
    return {"tp":tp,"tn":tn,"fp":fp,"fn":fn,"recall":div(tp,tp+fn),"false_positive_rate":div(fp,fp+tn),"precision":div(tp,tp+fp),"f1":div(2*tp,2*tp+fp+fn),"accuracy":div(tp+tn,len(rows))}
delta=max(abs(a[2]-b[2]) for a,b in zip(old["rows"],new["rows"]))
disagree=sum(a[3]!=b[3] for a,b in zip(old["rows"],new["rows"]))
result={"dataset":"Hannousse cleaned PHP benchmark (2021), source archive classification folders","published_counts":old["source_counts"],"archive_sha256":old["archive_sha256"],"evaluated":len(old["rows"]),"skipped_by_label":old["skipped"],"legacy":metrics(old["rows"]),"modern":metrics(new["rows"]),"max_probability_delta":delta,"prediction_disagreements":disagree,"caveat":"PHP-only; benchmark predates the original model and possible training overlap means this is not an independent modern generalization estimate. Classifier alone, not end-to-end rules or heuristics; exact-byte duplicates removed, invalid UTF-8 and oversize files skipped."}
print(json.dumps(result,indent=2))
assert delta<=1e-7 and disagree==0
pathlib.Path(sys.argv[3]).write_text(json.dumps(result,indent=2))
