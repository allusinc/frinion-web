"""refund.html 렌더링 검증 하네스 (quickjs, DOM 스텁)

- refund.html 인라인 스크립트를 그대로 실행해 renderReport() 결과 HTML과
  구글시트로 보내는 payload를 확인한다.
- 상세 세액·매출·납부 금액이 고객 화면에 남아 있지 않은지 검사한다.
사용: python3 test_render.py
"""
import json
import re
import sys

import quickjs

def load_sample():
    """test_local.py 의 모킹 하네스로 /api/hometax/check 응답 표본을 만든다."""
    import contextlib
    import io

    saved = sys.argv
    sys.argv = ["test_local.py", "happy"]
    ns = {"__name__": "tl_sample"}
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            exec(compile(open("test_local.py", encoding="utf-8").read(), "test_local.py", "exec"), ns)
    finally:
        sys.argv = saved
    return ns["res"]


html = open("refund.html", encoding="utf-8").read()
scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
assert len(scripts) == 1, f"inline script count = {len(scripts)}"
JS = scripts[0]

CTX = quickjs.Context()

PRELUDE = r"""
var __elements = {};
function El(id){
  this.id = id; this._html = ''; this._text = ''; this.value = ''; this.checked = false;
  this.classList = { _s: {}, add: function(c){ this._s[c]=1; }, remove: function(c){ delete this._s[c]; },
                     toggle: function(c, on){ if (on) this._s[c]=1; else delete this._s[c]; },
                     contains: function(c){ return Boolean(this._s[c]); } };
  this.disabled = false;
}
Object.defineProperty(El.prototype, 'innerHTML', {
  get: function(){ return this._html; }, set: function(v){ this._html = String(v); }
});
Object.defineProperty(El.prototype, 'textContent', {
  get: function(){ return this._text; }, set: function(v){ this._text = String(v); }
});
function el(id){
  if (!__elements[id]) __elements[id] = new El(id);
  return __elements[id];
}
globalThis.document = {
  getElementById: function(id){ return el(id); },
  querySelectorAll: function(){ return []; }
};
globalThis.localStorage = { _d:{}, getItem: function(k){ return this._d[k] === undefined ? null : this._d[k]; },
                            setItem: function(k,v){ this._d[k]=String(v); } };
globalThis.window = { scrollTo: function(){} };
globalThis.alert = function(m){ __log.push('ALERT ' + m); };
globalThis.confirm = function(){ return true; };
var __posts = [];
globalThis.fetch = async function(url, init){
  __posts.push({ url: String(url), body: init && init.body ? String(init.body) : '' });
  return { json: async function(){ return { ok: false, message: 'stub' }; } };
};
"""

CTX.eval(PRELUDE)
CTX.eval(JS)

sample = load_sample()

# liveSession 세팅 후 렌더
setup = """
liveSession = { authType: '0', userName: '박준원', juminFormatted: '820322-1234567',
                birthDate: '19820322', phone: '01074210602', token: 'tok-1' };
liveEmployees = null; liveYouth = null; liveSavedSession = null; lastLiveDetail = null;
renderReport(%s);
""" % json.dumps(sample, ensure_ascii=False)
CTX.eval(setup)

rendered = CTX.eval("document.getElementById('liveResultBox').innerHTML")
text_only = re.sub(r"<[^>]+>", " ", rendered)
text_only = re.sub(r"\s+", " ", text_only).strip()

posts = json.loads(CTX.eval("JSON.stringify(__posts)"))
print("== 렌더 결과 텍스트 ==")
print(text_only[:1200])
print()
print("== 시트로 보낸 payload (첫 건) ==")
if posts:
    body = json.loads(posts[0]["body"])
    for k, v in body.items():
        s = str(v)
        print(f"  {k}: {s[:160]}{'…' if len(s) > 160 else ''}")
else:
    print("  (전송 없음)")

# --- 검사 ---
fail = []
forbidden = [
    "매출(세금계산서)", "매입(세금계산서)", "납부서", "현금영수증", "조회 진단",
    "기장의무", "추계 경비율", "보수총액", "1,250,000", "3,300,000", "16,500,000",
    "통합고용세액공제", "사회보험료 세액공제", "노택우산", "12,500,000",
]
for f in forbidden:
    if f in text_only:
        fail.append(f"고객 화면에 상세 항목 노출: {f}")

required = ["홈택스 인증 완료", "프리니스" if False else "프리니온", "사업자번호", "환급", "검토한 뒤 연락드리겠습니다"]
for r in required:
    if r not in text_only:
        fail.append(f"필수 문구 누락: {r}")

if not posts:
    fail.append("구글시트로 전송된 payload 없음")
else:
    body = json.loads(posts[0]["body"])
    for k in ["est_range", "sales_total", "purchase_total", "cash_sales", "cash_purchase",
              "tax_paid_total", "napbu_income", "napbu_vat", "napbu_wht", "years_detail",
              "help_detail", "workers_detail", "status_detail", "detail_json"]:
        if k not in body or body[k] in ("", None):
            fail.append(f"payload 상세 필드 누락/빈값: {k}")
    if body.get("sales_total") != 16500000:
        fail.append(f"sales_total 예상 16500000, 실제 {body.get('sales_total')}")
    if body.get("napbu_income") != 1250000:
        fail.append(f"napbu_income 예상 1250000, 실제 {body.get('napbu_income')}")
    try:
        dj = json.loads(body["detail_json"])
        if len(dj.get("years", [])) != 5:
            fail.append("detail_json.years 개수 5 아님")
    except Exception as e:
        fail.append(f"detail_json 파싱 실패: {e}")

# --- 정밀 검토 신청(handleSubmit) 페이로드 ---
CTX.eval("""
document.getElementById('ownerName').value = '박준원';
document.getElementById('bizName').value = '프리니온';
document.getElementById('phone').value = '010-4497-0602';
document.getElementById('bizNo').value = '898-05-03660';
document.getElementById('email').value = '';
document.getElementById('industry').value = 'IT / 전문서비스 / 기타';
document.getElementById('refCode').value = '';
handleSubmit({ preventDefault: function(){} });
""")
posts2 = json.loads(CTX.eval("JSON.stringify(__posts)"))
lead = json.loads(posts2[-1]["body"]) if posts2 else {}
print()
print("== 정밀 검토 신청 payload ==")
for k in ["receipt_no", "corp_type", "has_employees", "est_range", "tax_paid_total"]:
    print(f"  {k}: {str(lead.get(k))[:80]}")
if lead.get("corp_type", "").find("홈택스 조회") < 0:
    fail.append("신청 payload corp_type 이 홈택스 조회 유형이 아님")
if "시뮬레이터" in str(lead.get("has_employees")) or "청년+1" in str(lead.get("has_employees")):
    fail.append("신청 payload has_employees 에 시뮬레이터 기본값이 섞임")
if lead.get("est_range") in (None, ""):
    fail.append("신청 payload 에 est_range 없음")

print()
print("== 검사 결과 ==")
if fail:
    for f in fail:
        print("  ✗", f)
    sys.exit(1)
print("  ✓ 고객 화면은 환급 가능 여부만, 상세 수치는 시트 payload에만 포함")
