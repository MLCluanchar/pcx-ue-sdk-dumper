import re
from pathlib import Path

root = Path(__file__).resolve().parent
source_path = root / "pcx-ue-sdk-dumper.em"
config_path = root / "pcx-ue-sdk-dumper.cfg"
source = source_path.read_text(encoding="utf-8")
config = config_path.read_text(encoding="utf-8")

# Strip comments and literals before checking structural delimiters.
out = []
i = 0
state = "code"
quote = ""
while i < len(source):
    c = source[i]
    n = source[i + 1] if i + 1 < len(source) else ""
    if state == "line_comment":
        if c == "\n":
            state = "code"
            out.append(c)
        i += 1
        continue
    if state == "block_comment":
        if c == "*" and n == "/":
            state = "code"
            i += 2
        else:
            out.append("\n" if c == "\n" else " ")
            i += 1
        continue
    if state == "string":
        if c == "\\":
            i += 2
            continue
        if c == quote:
            state = "code"
        i += 1
        continue
    if c == "/" and n == "/":
        state = "line_comment"
        i += 2
        continue
    if c == "/" and n == "*":
        state = "block_comment"
        i += 2
        continue
    if c in ('"', "'"):
        state = "string"
        quote = c
        i += 1
        continue
    out.append(c)
    i += 1
assert state in ("code", "line_comment"), f"unterminated lexical state: {state}"
clean = "".join(out)
pairs = {")": "(", "]": "[", "}": "{"}
stack = []
for char in clean:
    if char in "([{":
        stack.append(char)
    elif char in ")]}":
        assert stack, f"unexpected {char}"
        assert stack.pop() == pairs[char], f"mismatched {char}"
assert not stack, f"unclosed delimiters: {stack[-10:]}"

assert "DungeonCrawler" not in source, "process must not be hard-coded"
assert not re.search(r"ref_process\s*\(\s*[\"\']", source), "literal process auto-detection found"
assert "ref_process(static_cast<uint32>(candidate))" in source
assert "ref_process(static_cast<uint32>(target_pid))" in source
assert "Start Dump" in source and "register_routine" in source
assert "Search by name or PID" in source and "visible_processes" in source and "handle_search_input" in source
assert not re.search(r"\b(?:layer_t|frame_t|widget_t)\b", source)
assert ".rvm(" in source
assert "gnames_rva=0;gobjects_rva=0;" in source, "expected neutral profile defaults"
assert "if(gnames_rva==0||gobjects_rva==0)" in source, "missing profile validation"
assert not re.search(r"\b(?:wvm|wu\d+|wf\d+|write_virtual_memory|alloc_vm|override_dtb)\s*\(", source)
for filename in ("Objects.txt", "sdk-types.jsonl", "sdk-functions.jsonl", "sdk-enums.jsonl", "sdk-errors.json", "sdk-generation-report.json", "SDK.hpp", "manifest.json"):
    assert filename in source, f"missing output: {filename}"
for token in ("enum_layout_unresolved", "header_evidence_hex", "write/readback", 'DEFAULT_OUTPUT="UE-SDK-Dumps"'):
    assert token in source, f"missing safeguard/evidence: {token}"
assert "int64 main()" in source and "int64 unload()" in source

settings = {}
for line in config.splitlines():
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    settings[key.strip()] = value.strip()
for key in ("gnames_rva", "gobjects_rva"):
    assert int(settings[key], 0) >= 0, f"invalid {key}"
assert settings["include_functions"] in ("0", "1")
assert settings["include_enums"] in ("0", "1")
assert settings["output_root"] == "UE-SDK-Dumps"
assert not re.search(r"[A-Za-z]:[/\\]Users[/\\]", source + config, re.I), "personal path in source or sample config"
print("PASS: PCX script structure, manual process selection, read-only gates, outputs and config")
print(source_path)
print(config_path)
