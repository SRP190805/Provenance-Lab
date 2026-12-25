#!/usr/bin/env python3
"""Consumer-side gate: cryptographic checks first, then policy. Fails closed."""
import argparse, base64, datetime as dt, difflib, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
COSIGN = os.environ.get("COSIGN") or (os.path.join(HERE, "cosign") if os.path.exists(os.path.join(HERE, "cosign")) else "cosign")
MAX_BYTES = 20_000_000
# Only plain version ranges: no git, URL, file, alias or "user/repo" specs.
REGISTRY_SPEC = re.compile(r"^(\*|[\^~<>=]*\s*v?\d[\w.\-+ <>=|^~*]*)$")

class Block(Exception):
    pass

def read(path):
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Block(f"{path} is too large")
    return data

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def cosign(*args):
    r = subprocess.run([COSIGN, *args], capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise Block(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "cosign failed")

def unpack(data):
    """Read the tarball in memory (never extract to disk)."""
    files, seen, total = {}, set(), 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar:
            if m.isdir():
                continue
            parts = m.name.split("/")
            if not m.isfile() or parts[0] != "package" or ".." in parts or "." in parts or "" in parts:
                raise Block(f"unsafe tar entry: {m.name!r}")
            if m.name.lower() in seen:
                raise Block(f"duplicate tar entry: {m.name!r}")
            seen.add(m.name.lower())
            total += m.size
            if total > MAX_BYTES:
                raise Block("unpacked package is too large")
            files[m.name[len("package/"):]] = tar.extractfile(m).read()
    if "package.json" not in files:
        raise Block("no package.json")
    return files

def check_provenance(bundle_bytes, expected):
    env = json.loads(bundle_bytes)["dsseEnvelope"]
    st = json.loads(base64.b64decode(env["payload"]))
    if st["predicateType"] != "https://slsa.dev/provenance/v1":
        raise Block("wrong predicate type")
    p = st["predicate"]
    wf = p["buildDefinition"]["externalParameters"]["workflow"]
    got = {"builder_id": p["runDetails"]["builder"]["id"], "repository": wf["repository"], "ref": wf["ref"]}
    bad = [f"{k}={got[k]!r}" for k in expected if got[k] != expected[k]]
    if bad:
        raise Block("unexpected " + ", ".join(bad))

def check_scripts(files, pkg, key, digest, policy):
    found = [s for s in policy["blocked_scripts"] if s in pkg.get("scripts", {})]
    if "binding.gyp" in files:
        found.append("binding.gyp (implicit node-gyp build)")
    if found and policy["allow_install_scripts"].get(key) != digest:
        raise Block("install-time code: " + ", ".join(found))

def check_dependencies(files, pkg):
    bad = []
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in pkg.get(field, {}).items():
            if not isinstance(spec, str) or not REGISTRY_SPEC.match(spec.strip()):
                bad.append(f"{field}.{name} -> {spec}")
    if any(f.startswith("node_modules/") for f in files) or pkg.get("bundleDependencies") or pkg.get("bundledDependencies"):
        bad.append("bundled dependencies")
    if bad:
        raise Block("non-registry or bundled dependency: " + "; ".join(bad))

def check_cooldown(registry, key, days):
    stamp = json.loads(read(registry)).get(key)
    if not stamp:
        raise Block("publish time unknown")
    age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if age < dt.timedelta(days=days):
        raise Block(f"published {age.total_seconds()/3600:.0f}h ago, minimum is {days} days")

def diff_report(old, new):
    out = []
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a == b:
            continue
        out += difflib.unified_diff(
            (a or b"").decode("utf-8", "replace").splitlines(),
            (b or b"").decode("utf-8", "replace").splitlines(),
            f"approved/{name}", f"candidate/{name}", lineterm="")
    # Strip control characters so package content cannot rewrite the reviewer's terminal.
    return "\n".join(re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", l) for l in out)

def check_review(files, key, digest, approvals_path, baseline):
    approvals = json.loads(read(approvals_path))
    if approvals.get(key) == digest:
        return
    if not baseline:
        raise Block("not approved and no approved baseline to diff against")
    old_data = read(baseline)
    if sha256(old_data) not in approvals.values():
        raise Block("baseline is not an approved release")
    print("\n----- diff for review -----\n" + diff_report(unpack(old_data), files) + "\n---------------------------")
    raise Block(f"changes not reviewed (to approve, add \"{key}\": \"{digest}\" to {os.path.basename(approvals_path)})")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tarball")
    for name in ("key", "sig", "att", "registry", "approvals"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--policy", default=os.path.join(HERE, "policy.json"))
    ap.add_argument("--baseline", help="last approved tarball")
    ap.add_argument("--out", help="on PASS, write the exact verified bytes here")
    ap.add_argument("--json", action="store_true", help="print a machine-readable result as the last line")
    args = ap.parse_args()
    results, work = {}, tempfile.mkdtemp()

    def run(name, fn):
        try:
            fn()
            results[name] = "PASS"
        except Exception as e:  # any error is a failure
            results[name] = "FAIL"
            print(f"  [FAIL] {name}: {e}")
            return False
        print(f"  [ ok ] {name}")
        return True

    try:
        policy = json.loads(read(args.policy))
        # Snapshot inputs once so what we check is what we later install.
        data, sig, att = read(args.tarball), read(args.sig), read(args.att)
        blob, sigf, attf = (os.path.join(work, n) for n in ("pkg.tgz", "sig.json", "att.json"))
        for path, content in ((blob, data), (sigf, sig), (attf, att)):
            with open(path, "wb") as f:
                f.write(content)
        # Lab mode: local key, no transparency log, so the trusted root is empty.
        root = os.path.join(work, "root.json")
        with open(root, "w") as f:
            json.dump({"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}, f)
        common = ["--key", args.key, "--new-bundle-format", "--trusted-root", root, "--insecure-ignore-tlog=true"]
        # Layer 1: authenticity. Untrusted bytes are not parsed unless all of it passes.
        authentic = (
            run("signature", lambda: cosign("verify-blob", *common, "--bundle", sigf, blob))
            and run("attestation", lambda: cosign("verify-blob-attestation", *common, "--type", "slsaprovenance1", "--bundle", attf, blob))
            and run("provenance", lambda: check_provenance(att, policy["provenance"])))
        # Layer 2: is this something we want to run?
        if authentic:
            state = {}
            def manifest():
                state["files"] = unpack(data)
                pkg = state["pkg"] = json.loads(state["files"]["package.json"])
                if pkg["name"] != policy["package"]:
                    raise Block(f"unexpected package name {pkg['name']!r}")
                state["key"] = f"{pkg['name']}@{pkg['version']}"
            if run("manifest", manifest):
                files, pkg, key, digest = state["files"], state["pkg"], state["key"], sha256(data)
                run("install-scripts", lambda: check_scripts(files, pkg, key, digest, policy))
                run("dependencies", lambda: check_dependencies(files, pkg))
                run("cooldown", lambda: check_cooldown(args.registry, key, policy["cooldown_days"]))
                if policy["require_review_of_changes"]:
                    run("diff-review", lambda: check_review(files, key, digest, args.approvals, args.baseline))
        ok = bool(results) and "FAIL" not in results.values()
        if ok and args.out:
            shutil.copyfile(blob, args.out)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("VERDICT:", "ALLOW" if ok else "BLOCK")
    if args.json:
        print(json.dumps(results))
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
