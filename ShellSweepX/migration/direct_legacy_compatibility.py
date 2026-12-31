"""Prove direct compatibility of the original author-verified model under the locked runtime; benign fixtures only."""
import hashlib,json,pathlib,joblib,numpy as np,sklearn,warnings
base=pathlib.Path("/legacy")
d=json.loads(pathlib.Path("/exchange/legacy.json").read_text())
for name,digest in d["source_hashes"].items():
    assert hashlib.sha256((base/name).read_bytes()).hexdigest()==digest
with warnings.catch_warnings(record=True) as captured:
    warnings.simplefilter("always")
    model=joblib.load(base/"model.pkl")
    vec=joblib.load(base/"vectorizer.pkl")
    x=vec.transform(d["fixtures"])
    p=model.predict_proba(x)
    labels=model.predict(x)
np.testing.assert_allclose(x.toarray(),np.asarray(d["fixture_vectors"]),rtol=1e-7,atol=1e-8)
np.testing.assert_allclose(p,np.asarray(d["fixture_probabilities"]),rtol=1e-7,atol=1e-8)
np.testing.assert_array_equal(labels,d["fixture_labels"])
print(json.dumps({"scikit_learn":sklearn.__version__,"fixture_count":len(labels),"max_probability_delta":float(np.max(np.abs(p-np.asarray(d["fixture_probabilities"])))),"warning_types":sorted({type(w.message).__name__ for w in captured}),"artifact_bytes_unchanged":True},indent=2))
