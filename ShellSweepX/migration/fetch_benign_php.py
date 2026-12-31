"""Collect exact, reviewed public benign PHP bytes. Never execute or log content."""
import hashlib, json, pathlib, re, sys, urllib.parse, urllib.request, concurrent.futures
manifest=pathlib.Path(sys.argv[1]); root=pathlib.Path(sys.argv[2])
rows=json.loads(manifest.read_text())
assert len(rows)==128 and len({r["sha256"] for r in rows})==128
allowed={"getgrav/grav","symfony/demo","slimphp/Slim-Skeleton"}
def fetch(r):
    assert r["repo"] in allowed and re.fullmatch(r"[0-9a-f]{40}",r["commit"])
    path=pathlib.PurePosixPath(r["source_path"])
    assert not path.is_absolute() and ".." not in path.parts and path.suffix==".php"
    digest=r["sha256"]; assert re.fullmatch(r"[0-9a-f]{64}",digest)
    u="https://raw.githubusercontent.com/"+r["repo"]+"/"+r["commit"]+"/"+urllib.parse.quote(str(path),safe="/")
    req=urllib.request.Request(u,headers={"User-Agent":"ShellSweepX-benign-project-verification"})
    with urllib.request.urlopen(req,timeout=30) as res:
        assert urllib.parse.urlsplit(res.geturl()).hostname=="raw.githubusercontent.com"
        data=res.read(1024*1024+1)
    assert 0<len(data)<=1024*1024 and hashlib.sha256(data).hexdigest()==digest
    data.decode("utf-8",errors="strict")
    (root/(digest+".txt")).write_bytes(data)
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    for _ in pool.map(fetch,rows):pass
assert len(list(root.glob("*.txt")))==len(rows)
print("Verified",len(rows),"pinned benign source files")
