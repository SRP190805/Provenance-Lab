#!/usr/bin/env python3
"""Build signed releases, run the gate on each, and assert the outcome. Everything is local."""
import datetime as dt, hashlib, json, os, shutil, subprocess, sys, tempfile
from verify import COSIGN, HERE

OUT = os.path.join(HERE, "out")
ENV = dict(os.environ, COSIGN_PASSWORD="")  # throwaway lab key only

def sh(*cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"{' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r

# Canaries are harmless: they only write a marker file into the local demo folder.
POSTINSTALL_CANARY = "require('fs').writeFileSync(require('path').join(process.env.INIT_CWD || '.', 'CANARY_FIRED.txt'), 'install-time code ran\\n');\n"
CLEAN = "module.exports = (n) => `Hello, ${n}`;\n"
RUNTIME_CANARY = "require('fs').writeFileSync('CANARY_FIRED.txt', 'import-time code ran\\n');\n" + CLEAN
FIXED = "module.exports = (n = 'world') => `Hello, ${n}`;\n"

# version: (index.js, extra manifest, extra files, age in days, approved, ref)
RELEASES = {
    "1.0.0": (CLEAN, {}, {}, 60, True, "refs/heads/main"),
    "1.0.1": (CLEAN, {"scripts": {"postinstall": "node canary.js"}}, {"canary.js": POSTINSTALL_CANARY}, 30, False, "refs/heads/main"),
    "1.0.2": (RUNTIME_CANARY, {}, {}, 30, False, "refs/heads/main"),
    "1.0.3": (CLEAN, {"optionalDependencies": {"lab-setup": "github:example/lab-greeter#0000000"}}, {}, 30, False, "refs/heads/main"),
    "1.0.4": (FIXED, {}, {}, 30, True, "refs/heads/main"),
    "1.0.5": (FIXED, {}, {}, 0, True, "refs/heads/main"),
    "1.0.6": (FIXED, {}, {}, 30, True, "refs/pull/7/merge"),
}

def build(version, spec, key):
    index, extra, files, _, _, ref = spec
    src = os.path.join(OUT, "src", version)
    os.makedirs(src)
    manifest = {"name": "lab-greeter", "version": version, "main": "index.js", **extra}
    for name, text in {"package.json": json.dumps(manifest, indent=2), "index.js": index, **files}.items():
        with open(os.path.join(src, name), "w") as f:
            f.write(text)
    sh("npm", "pack", "--ignore-scripts", "--pack-destination", OUT, cwd=src)
    tgz = os.path.join(OUT, f"lab-greeter-{version}.tgz")
    predicate = {
        "buildDefinition": {"buildType": "https://lab.example/npm-pack/v1",
                            "externalParameters": {"workflow": {"repository": "https://github.com/example/lab-greeter", "ref": ref}}},
        "runDetails": {"builder": {"id": "https://lab.example/builders/release"}}}
    with open(tgz + ".predicate.json", "w") as f:
        json.dump(predicate, f, indent=2)
    common = ["--key", key, "--new-bundle-format", "--tlog-upload=false", "--yes"]
    sh(COSIGN, "sign-blob", *common, "--bundle", tgz + ".sig.json", tgz)
    sh(COSIGN, "attest-blob", *common, "--type", "slsaprovenance1", "--predicate", tgz + ".predicate.json", "--bundle", tgz + ".att.json", tgz)
    return tgz

def gate(tgz, meta, show=True):
    """meta is the tarball whose signature and attestation are presented."""
    cmd = [sys.executable, os.path.join(HERE, "verify.py"), tgz, "--key", f"{OUT}/cosign.pub",
           "--sig", meta + ".sig.json", "--att", meta + ".att.json", "--registry", f"{OUT}/registry.json",
           "--approvals", f"{OUT}/approvals.json", "--baseline", f"{OUT}/lab-greeter-1.0.0.tgz",
           "--out", f"{OUT}/verified.tgz", "--json"]
    r = sh(*cmd, check=False)
    lines = r.stdout.rstrip().splitlines()
    if show:
        print("\n".join(lines[:-1]))
    failed = {k for k, v in json.loads(lines[-1]).items() if v == "FAIL"}
    assert (r.returncode == 0) == (not failed), r.stdout + r.stderr
    return failed

def install(tgz, *flags, load=False):
    d = tempfile.mkdtemp()
    with open(f"{d}/package.json", "w") as f:
        f.write('{"name":"victim","version":"1.0.0"}')
    sh("npm", "install", tgz, "--offline", "--no-audit", "--no-fund", "--foreground-scripts", *flags, cwd=d)
    if load:
        sh("node", "-e", "require('lab-greeter')", cwd=d)
    fired = os.path.exists(f"{d}/CANARY_FIRED.txt")
    shutil.rmtree(d)
    return fired

def main():
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    sh(COSIGN, "generate-key-pair", cwd=OUT)
    key = f"{OUT}/cosign.key"
    tgz = {v: build(v, s, key) for v, s in RELEASES.items()}
    now = dt.datetime.now(dt.timezone.utc)
    registry, approvals = {}, {}
    for v, s in RELEASES.items():
        registry[f"lab-greeter@{v}"] = (now - dt.timedelta(days=s[3], hours=1)).isoformat()
        if s[4]:
            with open(tgz[v], "rb") as f:
                approvals[f"lab-greeter@{v}"] = hashlib.sha256(f.read()).hexdigest()
    for name, obj in (("registry", registry), ("approvals", approvals)):
        with open(f"{OUT}/{name}.json", "w") as f:
            json.dump(obj, f, indent=2)
    tampered = f"{OUT}/tampered.tgz"
    with open(tgz["1.0.4"], "rb") as a, open(tampered, "wb") as b:
        b.write(a.read() + b"x")

    cases = [
        ("1.0.0 clean baseline", tgz["1.0.0"], tgz["1.0.0"], set()),
        ("1.0.1 SIGNED, postinstall canary", tgz["1.0.1"], tgz["1.0.1"], {"install-scripts", "diff-review"}),
        ("1.0.2 SIGNED, import-time canary", tgz["1.0.2"], tgz["1.0.2"], {"diff-review"}),
        ("1.0.3 SIGNED, git optionalDependency", tgz["1.0.3"], tgz["1.0.3"], {"dependencies", "diff-review"}),
        ("1.0.4 reviewed bug fix", tgz["1.0.4"], tgz["1.0.4"], set()),
        ("1.0.5 reviewed but brand new", tgz["1.0.5"], tgz["1.0.5"], {"cooldown"}),
        ("1.0.6 built from a PR ref", tgz["1.0.6"], tgz["1.0.6"], {"provenance"}),
        ("tampered tarball", tampered, tgz["1.0.4"], {"signature"}),
    ]
    summary = []
    for title, t, meta, expected in cases:
        print(f"\n=== {title} ===")
        got = gate(t, meta)
        assert got == expected, f"{title}: expected {expected}, got {got}"
        summary.append(f"{title:40} {'ALLOW' if not got else 'BLOCK: ' + ', '.join(sorted(got))}")

    print("\n=== What the canaries do if nothing stops them ===")
    checks = [("1.0.1 installed with scripts allowed", install(tgz["1.0.1"], "--ignore-scripts=false", "--dangerously-allow-all-scripts"), True),
              ("npm install 1.0.1 --ignore-scripts", install(tgz["1.0.1"], "--ignore-scripts"), False),
              ("1.0.2 --ignore-scripts, then require()", install(tgz["1.0.2"], "--ignore-scripts", load=True), True)]
    for label, fired, expected in checks:
        assert fired == expected, label
        print(f"{label:40} canary {'FIRED' if fired else 'did not fire'}")
    print("\n=== Summary ===\n" + "\n".join(summary) + f"\n\nAll {len(cases) + len(checks)} assertions passed.")

if __name__ == "__main__":
    main()
