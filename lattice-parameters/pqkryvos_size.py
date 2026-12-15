"""Reproduce the 100-option PQKryvos comparison using the external artifact."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

PIN = "5fa89cb4036252242ba621ff6070c51a591dca22"
NAME = "singleVoteComplete_bitsVotes1_nVotes100"
CIRCUIT = "circuits/benchmark/ballotvalidity/goldilocks/SingleVote/bitsVotes1nVotes100"
Q = 18446744069414584321  # Goldilocks


def factor_constant_key(path):
    """Speed up Circom's expansion in a disposable copy of the benchmark.

    With the benchmark's constant key entries (2), each convolution
    coefficient in mult486.circom is a sum of three intervals. Preserve
    the original helper's incoming accumulator as well as the caller's +=.
    """
    text = path.read_text()
    start = text.index("template commitSnarkField(")
    at = text.index("    // --- Matrix-Vector Product", start)
    prefix = """
    signal pref[k-n][N+1];
    for (var j=0; j<k-n; j++) {
        pref[j][0] <== 0;
        for (var t=0; t<N; t++) {
            pref[j][t+1] <== pref[j][t] + r[j][t];
            for (var i=0; i<=n; i++) { assert(comkey[i][j][t]==2); }
        }
    }
"""
    old = "aux += multiplyPolynomialsModPhi(aux,comkey[i][j],r[j],N,s);"
    if text.count(old) != 1:
        raise ValueError("Unexpected PQKryvos commitment code")
    text = text[:at] + prefix + text[at:]
    path.write_text(text.replace(old, """var c = pref[j][s+1] + pref[j][1+(s%243)] - pref[j][N];
                    if(s<242){ c+=pref[j][N]-pref[j][244+s]; }
                    aux += aux + 2*c;"""))


def check_commitment(witness):
    """Evaluate all public coefficients directly with the source's three sums."""
    def coefficient(j, s):
        r = [(0, 1, -1)[(i + 2*j) % 3] for i in range(486)]
        return 2 * sum((r[s-t] if s >= t else 0)
                       + (r[729+s-t] if 729+s-t < 486 else 0)
                       - (r[486+s%243-t] if s%243 < t else 0) for t in range(486))

    terms = [[coefficient(j, s) for s in range(486)] for j in range(7)]
    for i in range(7):
        for s in range(486):
            idx = i+7 if i < 6 else 6
            value = (0, 1, -1)[(s + 2*idx) % 3]
            for j in range(7 if i < 6 else 6):
                value += value + terms[j][s]
            if i == 6 and s == 0:
                value += 1
            if int(witness[1+i*486+s]) != value % Q:
                raise ValueError(f"Public output mismatch at ({i}, {s})")


def run(args, tmp):
    repo = args.repo.resolve()
    def git(*cmd):
        return subprocess.check_output(["git", *cmd], cwd=repo, text=True).strip()

    if git("rev-parse", "HEAD") != PIN or git("diff", "HEAD", "--name-only", "--", "circom", "libiop"):
        raise ValueError(f"Use an unmodified PQKryvos checkout at {PIN}")
    source = repo / "circom"
    if args.fast:
        source = Path(shutil.copytree(source, tmp / "circom"))
        factor_constant_key(source / "circuits/src/crypto/commitment.circom")
    with (tmp / "compile.log").open("w") as log:
        subprocess.run(["circom", source / CIRCUIT / (NAME + ".circom"), "--O2", "--prime",
                        "goldilocks", "--r1cs", "--json", "--wasm", "-o", tmp],
                       stdout=log, check=True)
    if "public outputs: 3402" not in (tmp / "compile.log").read_text():
        raise ValueError("Unexpected number of commitment coefficients")

    # A deterministic size fixture. Encode large field values as decimal
    # strings so that JavaScript never rounds them to floating point.
    data = {"message": [["1"] + ["0"] * 485],
            "randomness": [[[str((0, 1, Q-1)[(i+2*j) % 3]) for i in range(486)]
                            for j in range(13)]]}
    (tmp / "input.json").write_text(json.dumps(data))
    subprocess.run(["node", "-e", """
const fs = require('fs');
const base = './' + process.argv[1] + '_js/';
const calculator = require(base + 'witness_calculator.js');
calculator(fs.readFileSync(base + process.argv[1] + '.wasm')).then(async w => {
    const values = await w.calculateWitness(JSON.parse(fs.readFileSync('input.json')), 1);
    fs.writeFileSync('witness.json', JSON.stringify(values.map(String)));
});
""", NAME], cwd=tmp, check=True)
    check_commitment(json.loads((tmp / "witness.json").read_text()))
    output = subprocess.check_output([args.ligero.resolve(), tmp / (NAME + "_constraints.json"),
                                      tmp / "compile.log", tmp / "witness.json"], text=True)
    if "R1CS satisfied: 1" not in output or "Proof verification: true" not in output:
        raise ValueError("The external proof did not verify")
    proof = int(re.search(r"Proof size \(bytes, total\): (\d+)", output).group(1))
    commitment = 7 * 486 * 8
    print(f"Verified. Commitment {commitment} B, proof {proof} B, "
          f"sum {(commitment + proof) / 1024:.1f} KiB")
    if proof != 668160:
        raise SystemExit("Proof size differs from the reported run")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path, help="path to the PQKryvos checkout")
    parser.add_argument("ligero", type=Path, help="path to its Goldilocks ligero executable")
    parser.add_argument("--fast", action="store_true", help="factor the benchmark's constant key")
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
