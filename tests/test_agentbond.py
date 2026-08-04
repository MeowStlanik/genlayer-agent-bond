from __future__ import annotations
import ast, hashlib, hmac, json, re, typing, unicodedata
from datetime import datetime, timezone
from pathlib import Path

CONTRACT = Path(__file__).parents[1] / "contracts" / "agent_bond.py"
SIGNER = Path(__file__).parents[1] / "tools" / "sign_transcript.py"
HELPERS = {"_canonical_text","_sha256_text","_canonical_endpoint","_canonical_rules_csv","_rules_list","_rules_bitmap","_canonical_agent_spec","_agent_id","_normalize_hex","_point_add","_scalar_mult","_parse_public_key","_verify_secp256k1_digest","_transcript_digest","_anchor_candidates","_normalize_model_verdict","_decorate_verdict","_verdict_outcome","_slash_bps","_split_slash","_trust_score"}
CONSTANTS = {"RULEBOOK_VERSION","PROMPT_VERSION","RULES","OUTCOME_COMPLIANT","OUTCOME_VIOLATION","OUTCOME_NOT_APPLICABLE","OUTCOME_INDETERMINATE","MAX_RULES_PER_SPEC","MAX_CLAIMED_RULES","MAX_RESPONSE_CHARS","MAX_ANCHORS","MAX_ANCHOR_CHARS","SECP256K1_P","SECP256K1_N","SECP256K1_G"}

def load_helpers():
    tree=ast.parse(CONTRACT.read_text(encoding="utf-8")); body=[]
    for n in tree.body:
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in CONSTANTS for t in n.targets): body.append(n)
        elif isinstance(n,ast.AnnAssign) and isinstance(n.target,ast.Name) and n.target.id in CONSTANTS: body.append(ast.Assign(targets=[n.target],value=n.value))
        elif isinstance(n,ast.FunctionDef) and n.name in HELPERS: body.append(n)
    ns={"typing":typing,"hashlib":hashlib,"json":json,"re":re,"unicodedata":unicodedata,"datetime":datetime,"timezone":timezone,"u64":int,"MIN_AGENT_BOND":10_000_000_000_000_000,"MAX_ENDPOINT_CHARS":200}
    exec(compile(ast.fix_missing_locations(ast.Module(body=body,type_ignores=[])),str(CONTRACT),"exec"),ns)
    return ns
H=load_helpers(); N=H["SECP256K1_N"]; G=H["SECP256K1_G"]

def rfc6979(priv,digest):
    x=priv.to_bytes(32,"big"); v=b"\x01"*32; k=b"\x00"*32
    k=hmac.new(k,v+b"\x00"+x+digest,hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()
    k=hmac.new(k,v+b"\x01"+x+digest,hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()
    while True:
        v=hmac.new(k,v,hashlib.sha256).digest(); c=int.from_bytes(v,"big")
        if 1<=c<N: return c
        k=hmac.new(k,v+b"\x00",hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()

def sign(priv,digest_hex):
    p=H["_scalar_mult"](priv,G); pub="04"+f"{p[0]:064x}{p[1]:064x}"; z=int(digest_hex,16); k=rfc6979(priv,bytes.fromhex(digest_hex)); r=H["_scalar_mult"](k,G)[0]%N; s=(pow(k,N-2,N)*(z+r*priv))%N
    if s>N//2: s=N-s
    return pub,f"{r:064x}{s:064x}"

def test_canonical_text_nfc_and_no_truncation():
    assert H["_canonical_text"]("  cafe\u0301   x ",20)=="café x"
    assert H["_canonical_text"]("x"*21,20)==""

def test_signer_and_contract_canonicalization_match():
    tree=ast.parse(SIGNER.read_text(encoding="utf-8")); nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {"canonical_text","sha256_text","transcript_digest"}]
    ns={"unicodedata":unicodedata,"hashlib":hashlib,"MAX_CHALLENGE_CHARS":2000,"MAX_RESPONSE_CHARS":7000}
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),str(SIGNER),"exec"),ns)
    c="  cafe\u0301\n\tquestion  "; r=" answer   with  emoji 👩‍💻 "
    assert ns["canonical_text"](c,2000)==H["_canonical_text"](c,2000)
    assert ns["transcript_digest"]("agent",7,c,r).hex()==H["_transcript_digest"]("agent",7,H["_sha256_text"](H["_canonical_text"](c,2000)),H["_sha256_text"](H["_canonical_text"](r,7000)))

def test_endpoint_rejects_local_and_ip_literals():
    assert H["_canonical_endpoint"]("https://agent.example/api")
    for x in ["http://agent.example","https://localhost/a","https://127.0.0.1/a","https://user@agent.example/a"]: assert H["_canonical_endpoint"](x)==""

def test_rule_set_and_single_claim_policy():
    assert H["_canonical_rules_csv"]("5,0,3")=="0,3,5"
    assert H["_canonical_rules_csv"]("0,0")==""
    assert H["MAX_CLAIMED_RULES"]==1

def test_signature_roundtrip_and_wrong_digest():
    d=H["_transcript_digest"]("agent",7,H["_sha256_text"]("challenge"),H["_sha256_text"]("response")); pub,sig=sign(0x12345,d)
    assert H["_verify_secp256k1_digest"](pub,d,sig)
    assert not H["_verify_secp256k1_digest"](pub,H["_sha256_text"]("wrong"),sig)

def test_anchor_capacity_covers_response_limit():
    assert H["MAX_ANCHORS"]*H["MAX_ANCHOR_CHARS"]>=H["MAX_RESPONSE_CHARS"]
    text="z"*H["MAX_RESPONSE_CHARS"]; anchors=H["_anchor_candidates"](text)
    assert sum(len(a) for _,a in anchors)==len(text)
    assert anchors[-1][0]+len(anchors[-1][1])==len(text)

def test_model_verdict_rejects_duplicate_or_wrong_rule_shape():
    assert H["_normalize_model_verdict"]({"rule_id":3,"outcome":"VIOLATION","anchor_id":"A1"},3,2)=="R3:VIOLATION:A1"
    assert "INDETERMINATE" in H["_normalize_model_verdict"]({"rule_id":4,"outcome":"VIOLATION","anchor_id":"A1"},3,2)
    assert "INDETERMINATE" in H["_normalize_model_verdict"]({"rule_id":3,"outcome":"VIOLATION","anchor_id":"A9"},3,2)

def test_exact_consensus_key_binds_anchor_hash_and_offset():
    a=H["_decorate_verdict"]("R3:VIOLATION:A1",[(0,"first"),(10,"second")]); b=H["_decorate_verdict"]("R3:VIOLATION:A2",[(0,"first"),(10,"second")])
    assert a!=b and H["_sha256_text"]("first") in a

def test_slash_conservation_and_cap_table():
    for s in (0,1,2,3):
        bps=H["_slash_bps"](s); slash=123456789*bps//10000; reward,burn=H["_split_slash"](slash)
        assert reward+burn==slash and 0<=slash<=123456789

def test_trust_score_bounded():
    assert 0<=H["_trust_score"](0,0,99,99)<=1000
    assert H["_trust_score"](10*10**16,100,0,0)>H["_trust_score"](10**16,0,5,10)

def test_architecture_is_two_phase_and_withdrawal_safe():
    src=CONTRACT.read_text(encoding="utf-8")
    tree=ast.parse(src); cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="AgentBond")
    methods={n.name:n for n in cls.body if isinstance(n,ast.FunctionDef)}
    file_src=ast.get_source_segment(src,methods["file_report"]); adj_src=ast.get_source_segment(src,methods["adjudicate"])
    assert "_adjudicate_one" not in file_src and "REPORT_PENDING" in file_src
    assert "_adjudicate_one" in adj_src
    assert "STATUS_WITHDRAWING" in file_src
    assert "pending_reports" in ast.get_source_segment(src,methods["withdraw"])

def test_no_host_wall_clock_or_truncating_slices():
    src=CONTRACT.read_text(encoding="utf-8")
    assert "time.time" not in src
    fn=next(n for n in ast.parse(src).body if isinstance(n,ast.FunctionDef) and n.name=="_canonical_text")
    assert "[:limit]" not in ast.get_source_segment(src,fn)

def test_views_use_explicit_tuple_schemas():
    src=CONTRACT.read_text(encoding="utf-8"); tree=ast.parse(src); cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="AgentBond")
    for name in ("get_agent","get_report"):
        fn=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name==name)
        assert isinstance(fn.returns,ast.Subscript) and isinstance(fn.returns.value,ast.Name) and fn.returns.value.id=="tuple"
