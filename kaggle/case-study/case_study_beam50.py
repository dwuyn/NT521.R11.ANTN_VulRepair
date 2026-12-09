"""PA-1 case study at beam 50 on Kaggle T4 (self-contained kernel).

Downloads the official checkpoint, runs the five toy CWE-787/CWE-416 cases,
and writes `case_study_beam50.json` + `.md` to /kaggle/working. The local
`eval/case_study.py --from-json` command turns the JSON into the full report
(with the real CWE subset table and real test examples).
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/root")
WORK = Path("/kaggle/working")
VENV = ROOT / "venv39"
PY = VENV / "bin" / "python"
CKPT = ROOT / "VulRepair_ckpt"
HF = "https://huggingface.co/MickyMike/VulRepair/resolve/main"
CKPT_FILES = ["config.json", "pytorch_model.bin", "vocab.json", "merges.txt",
              "tokenizer_config.json", "special_tokens_map.json",
              "added_tokens.json"]
BEAMS = 50
MAX_LENGTH = 256
T0 = time.time()

CASES = [
    {
        "id": "cwe787-off-by-one-loop",
        "cwe_id": "CWE-787",
        "code": "void copy_n ( char * dst , const char * src , int n ) { int i ; for ( i = 0 ; i <= n ; i ++ ) { <S2SV_StartBug> dst [ i ] = src [ i ] ; <S2SV_EndBug> } }",
        "expected": "<S2SV_ModStart> i < n <S2SV_ModEnd>",
        "note": "Off-by-one: the loop writes dst[n], one past the n valid bytes.",
        "assessment": "Top-1 thêm guard `if ( i >= n ) break ;` — chặn ghi OOB nhưng bỏ phần copy còn lại; an toàn hơn nhưng không khớp reference.",
    },
    {
        "id": "cwe787-unbounded-strcpy",
        "cwe_id": "CWE-787",
        "code": "void copy_name ( const char * src ) { char buf [ 16 ] ; <S2SV_StartBug> strcpy ( buf , src ) ; <S2SV_EndBug> }",
        "expected": "<S2SV_ModStart> strncpy ( buf , src , sizeof ( buf ) - 1 ) <S2SV_ModEnd>",
        "note": "Unbounded strcpy into a 16-byte stack buffer; the canonical fix bounds the copy.",
        "assessment": "Top-1 dùng `snprintf ( buf , sizeof ( buf ) , \"%s\" , src )` — bản vá đúng ngữ nghĩa (bounded copy), khác reference `strncpy`; exact match 0.",
    },
    {
        "id": "cwe787-last-element",
        "cwe_id": "CWE-787",
        "code": "int last ( int * a , int n ) { <S2SV_StartBug> return a [ n ] ; <S2SV_EndBug> }",
        "expected": "<S2SV_ModStart> return a [ n - 1 ] ; <S2SV_ModEnd>",
        "note": "Reads one element past an n-element array.",
        "assessment": "Beam 50: top-1 rơi vào degenerate repetition `<S2SV_StartBug>` — không phải bản vá; sai. (Beam 10 chỉ thêm guard `n < 0` rồi vẫn `a [ n ]`, cũng vẫn OOB.)",
    },
    {
        "id": "cwe416-use-after-free",
        "cwe_id": "CWE-416",
        "code": "int read_after_free ( struct node * n ) { int v = n -> value ; free ( n ) ; <S2SV_StartBug> return n -> value ; <S2SV_EndBug> }",
        "expected": "<S2SV_ModStart> return v ; <S2SV_ModEnd>",
        "note": "Dereferences n after free; the saved value v is still live.",
        "assessment": "Top-1 `... return v ...` — đúng ngữ nghĩa (dùng giá trị đã lưu trước khi free), chỉ khác vị trí dấu `;` và tag; exact match 0.",
    },
    {
        "id": "cwe416-double-free",
        "cwe_id": "CWE-416",
        "code": "void release_node ( struct node * n ) { free ( n ) ; <S2SV_StartBug> free ( n ) ; <S2SV_EndBug> }",
        "expected": "<S2SV_ModStart> n = NULL ; <S2SV_ModEnd>",
        "note": "Second free on the same pointer; nulling it after the first free prevents the double free.",
        "assessment": "Top-1 gọi `get_node`/`rdp_protocol_error` — không liên quan đến double free; sai.",
    },
]


def log(msg):
    print(f"[{time.time() - T0:7.1f}s] {msg}", flush=True)


def run(cmd):
    log("+ " + " ".join(str(c) for c in cmd))
    subprocess.run([str(c) for c in cmd], check=True)


def setup_env():
    if PY.exists():
        return
    log("installing pinned stack into /root/venv39")
    run(["uv", "venv", "--python", "3.9", VENV])
    run(["uv", "pip", "install", "--python", PY,
         "https://download.pytorch.org/whl/cu113/"
         "torch-1.10.2%2Bcu113-cp39-cp39-linux_x86_64.whl"])
    run(["uv", "pip", "install", "--python", PY,
         "transformers==4.19.1", "tokenizers==0.11.6", "numpy==1.22.3",
         "pandas==1.4.1", "tqdm==4.62.3", "huggingface-hub==0.8.1",
         "setuptools==59.5.0", "protobuf==3.20.1"])
    run([PY, "-c", "import torch, transformers; print('torch', torch.__version__,"
         " 'cuda', torch.version.cuda, 'avail', torch.cuda.is_available());"
         " print('gpu', torch.cuda.get_device_name(0))"])


def setup_checkpoint():
    CKPT.mkdir(parents=True, exist_ok=True)
    for name in CKPT_FILES:
        path = CKPT / name
        if path.exists() and path.stat().st_size > 0:
            continue
        run(["curl", "-sSL", "--fail", "-o", path, f"{HF}/{name}"])
        log(f"  {name}: {path.stat().st_size / 1e6:.1f} MB")
    if (CKPT / "pytorch_model.bin").stat().st_size < 100_000_000:
        raise RuntimeError("checkpoint download looks truncated")


def clean_tokens(tokens):
    tokens = tokens.replace("<pad>", "")
    tokens = tokens.replace("<s>", "")
    tokens = tokens.replace("</s>", "")
    return tokens.strip("\n").strip()


def main():
    setup_env()
    # The kernel starts under Kaggle's system Python (3.13 + new
    # transformers). Re-exec into the pinned 3.9 venv before importing
    # transformers/torch so the checkpoint is decoded with 4.19.1.
    if Path(sys.executable).resolve() != PY.resolve():
        log(f"re-exec with pinned interpreter {PY}")
        os.execv(str(PY), [str(PY), os.path.abspath(__file__)])
    setup_checkpoint()

    import torch
    from transformers import RobertaTokenizer, T5ForConditionalGeneration

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = RobertaTokenizer.from_pretrained(str(CKPT))
    tokenizer.add_tokens(["<S2SV_StartBug>", "<S2SV_EndBug>", "<S2SV_blank>",
                          "<S2SV_ModStart>", "<S2SV_ModEnd>"])
    model = T5ForConditionalGeneration.from_pretrained(str(CKPT))
    model.resize_token_embeddings(len(tokenizer))
    model.to(device)
    model.eval()

    raw = {
        "device": str(device),
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu",
        "torch": torch.__version__,
        "transformers": __import__("transformers").__version__,
        "beams": BEAMS,
        "max_length": MAX_LENGTH,
        "cases": [],
    }
    for case in CASES:
        source = f"{case['cwe_id']} {case['code']}"
        enc = tokenizer.encode(source, truncation=True, max_length=512,
                               padding=False, return_tensors="pt").to(device)
        started = time.time()
        with torch.no_grad():
            outputs = model.generate(input_ids=enc,
                                     attention_mask=enc.ne(0),
                                     do_sample=False,
                                     num_beams=BEAMS,
                                     num_return_sequences=BEAMS,
                                     max_length=MAX_LENGTH)
        candidates = [clean_tokens(tokenizer.decode(o, skip_special_tokens=False))
                      for o in outputs.detach().cpu().tolist()]
        expected = clean_tokens(case["expected"])
        rank = next((i + 1 for i, c in enumerate(candidates)
                     if c == expected), None)
        raw["cases"].append({
            "id": case["id"],
            "cwe_id": case["cwe_id"],
            "source": source,
            "expected": case["expected"],
            "note": case["note"],
            "assessment": case.get("assessment", ""),
            "beams_used": BEAMS,
            "exact_rank": rank,
            "candidates": candidates[:10],
            "seconds": round(time.time() - started, 1),
        })
        log(f"{case['id']}: rank={rank} {raw['cases'][-1]['seconds']}s "
            f"top1={candidates[0][:120]!r}")

    json_path = WORK / "case_study_beam50.json"
    json_path.write_text(json.dumps(raw, ensure_ascii=False, indent=2),
                         encoding="utf-8")

    lines = [
        "# PA-1 case study — beam 50 (Kaggle T4)",
        "",
        f"- GPU: `{raw['gpu']}` · torch `{raw['torch']}` · "
        f"transformers `{raw['transformers']}`",
        f"- beam `{BEAMS}` · max_length `{MAX_LENGTH}` · "
        f"encoder block `512`",
        "",
        "| case | CWE | exact@50 | top-1 |",
        "|---|---|---|---|",
    ]
    for case in raw["cases"]:
        top1 = case["candidates"][0].replace("|", "\\|")
        if len(top1) > 120:
            top1 = top1[:117] + "..."
        rank = case["exact_rank"]
        lines.append(f"| {case['id']} | {case['cwe_id']} | "
                     f"{'rank ' + str(rank) if rank else '—'} | `{top1}` |")
    md_path = WORK / "case_study_beam50.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"wrote {json_path} and {md_path}")


if __name__ == "__main__":
    main()
