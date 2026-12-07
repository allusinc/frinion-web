/**
 * 프리니온 경정청구 접수현황 — 접수 저장 + 내부 알림
 * 2026-12-08 개편: A~K 기본 접수 정보 + L~Y 상세 세액·신고 내역 저장
 *  · 홈페이지 고객 화면에는 상세 내역을 노출하지 않고, 시트·메일로만 남긴다.
 *  · 프론트(refund.html)가 보내는 JSON 필드
 *    est_range, est_min, est_max, sales_total, purchase_total, cash_sales, cash_purchase,
 *    tax_paid_total, napbu_income, napbu_vat, napbu_wht, years_detail, help_detail,
 *    workers_detail, status_detail, detail_json
 *  · dry_run: true 로 호출하면 시트에 쓰지 않고 기록될 행/메일 본문만 돌려준다(배포 확인용).
 */
var HEADERS_DETAIL = [
  "예상환급구간", "최근5년매출합계", "최근5년매입합계", "현금영수증매출", "현금영수증매입",
  "납부세액합계", "종합소득세납부서", "부가가치세납부서", "원천세납부서", "연도별상세",
  "신고도움·기장의무", "근로자인원", "조회상태·진단", "상세데이터(JSON)"
];
var MAIL_TO = "juneonepark@gmail.com,frinion22@gmail.com";

function doPost(e) {
  var data = {};
  try { data = JSON.parse((e && e.postData && e.postData.contents) || "{}"); } catch (err) { data = {}; }

  var sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  var now = Utilities.formatDate(new Date(), "Asia/Seoul", "yyyy-MM-dd HH:mm:ss");
  var row = [now].concat(buildRow(data));
  var subject = buildSubject(data);
  var body = buildBody(data, now);

  if (data.dry_run) {
    return json({ ok: true, dry_run: true, detail_headers: HEADERS_DETAIL, row: row, subject: subject, mail_body: body });
  }

  ensureDetailHeader(sheet);
  sheet.appendRow(row);
  try { MailApp.sendEmail(MAIL_TO, subject, body); } catch (err) { /* 메일 실패해도 저장은 유지 */ }
  return json({ ok: true, saved: true });
}

function doGet(e) {
  // 배포 상태 확인용 — 개인정보는 돌려주지 않는다.
  var sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  return json({
    ok: true,
    detail_headers: HEADERS_DETAIL,
    last_column: sheet.getLastColumn(),
    last_row: sheet.getLastRow()
  });
}

function buildRow(d) {
  var num = function (v) { var n = Number(v); return isNaN(n) || v === "" || v === null ? "" : n; };
  return [
    d.receipt_no || "",
    d.corp_type || "",
    d.owner_name || "",
    d.biz_name || "",
    d.biz_no || "",
    d.phone || "",
    d.email || "",
    d.industry || "",
    d.has_employees || "",
    d.ref_code || "",
    d.est_range || "",
    num(d.sales_total),
    num(d.purchase_total),
    num(d.cash_sales),
    num(d.cash_purchase),
    num(d.tax_paid_total),
    num(d.napbu_income),
    num(d.napbu_vat),
    num(d.napbu_wht),
    d.years_detail || "",
    d.help_detail || "",
    d.workers_detail || "",
    d.status_detail || "",
    d.detail_json || ""
  ];
}

function buildSubject(d) {
  var tail = d.est_range ? " · " + d.est_range : "";
  return "[프리니온 경정청구] " + (d.biz_name || "신규 접수") + " (" + (d.owner_name || "") + ")" + tail;
}

function buildBody(d, now) {
  var nl = "\n";
  var won = function (v) {
    var n = Number(v);
    if (isNaN(n) || n === 0) return "-";
    return n.toLocaleString("ko-KR") + "원";
  };
  var out =
    "[프리니온 경정청구 접수]" + nl + nl +
    "■ 접수 정보" + nl +
    "- 접수번호: " + (d.receipt_no || "") + nl +
    "- 유형: " + (d.corp_type || "") + nl +
    "- 상호명: " + (d.biz_name || "") + nl +
    "- 대표자: " + (d.owner_name || "") + nl +
    "- 연락처: " + (d.phone || "") + nl +
    "- 사업자번호: " + (d.biz_no || "-") + nl +
    "- 이메일/주소: " + (d.email || "-") + nl +
    "- 업종/주민번호: " + (d.industry || "-") + nl +
    "- 직원여부/메모: " + (d.has_employees || "-") + nl +
    "- 담당자코드: " + (d.ref_code || "-") + nl + nl;

  if (d.est_range || d.detail_json) {
    out +=
      "■ 환급 진단 (내부 참고)" + nl +
      "- 예상 환급 구간: " + (d.est_range || "-") + nl +
      "- 최근 5년 매출 합계: " + won(d.sales_total) + nl +
      "- 최근 5년 매입 합계: " + won(d.purchase_total) + nl +
      "- 현금영수증 매출/매입: " + won(d.cash_sales) + " / " + won(d.cash_purchase) + nl +
      "- 납부세액 합계: " + won(d.tax_paid_total) + nl +
      "  · 종합소득세 납부서: " + won(d.napbu_income) + nl +
      "  · 부가가치세 납부서: " + won(d.napbu_vat) + nl +
      "  · 원천세 납부서: " + won(d.napbu_wht) + nl +
      "- 신고도움·기장의무: " + (d.help_detail || "-") + nl +
      "- 근로자 인원: " + (d.workers_detail || "-") + nl +
      "- 조회 상태: " + (d.status_detail || "-") + nl;
    if (d.years_detail) out += "- 연도별 매출/매입:" + nl + d.years_detail + nl;
    out += nl + "※ 상세 원본(JSON)은 시트 Y열에 저장됩니다." + nl + nl;
  }

  out += "접수일시: " + now;
  return out;
}

function ensureDetailHeader(sheet) {
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(["접수일시", "접수번호", "유형", "대표자", "상호명", "사업자번호", "연락처",
      "이메일/사업장주소", "업종/주민등록번호", "직원여부", "추천코드"].concat(HEADERS_DETAIL));
    return;
  }
  if (sheet.getRange(1, 12).getValue() === "") {
    sheet.getRange(1, 12, 1, HEADERS_DETAIL.length).setValues([HEADERS_DETAIL]);
  }
}

function json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
