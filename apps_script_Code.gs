/**
 * 프리니온 경정청구 접수현황 — 접수 저장 + 내부 알림
 * 2026-12-08 개편: A~K 기본 접수 정보 + L~Y 상세 세액·신고 내역 저장
 *  · 홈페이지 고객 화면에는 상세 내역을 노출하지 않고, 시트·메일로만 남긴다.
 * · 프론트(refund.html)가 보내는 JSON 필드
 *   est_range, est_min, est_max, sales_total, purchase_total, cash_sales, cash_purchase,
 *   tax_paid_total, napbu_income, napbu_vat, napbu_wht, years_detail, help_detail,
 *   workers_detail, status_detail, detail_json
 *  · dry_run: true 로 호출하면 시트에 쓰지 않고 기록될 행/메일 본문만 돌려준다(배포 확인용).
 *
 * 2026-12-09 추가: Z~AB 사업자 상태 열
 *  · 폐업 사업장도 경정청구 대상이라 조회한 사업자의 상태(계속/휴업/폐업)와 폐업일을 따로 남긴다.
 *  · biz_status(사업자상태) / biz_closed_date(폐업일자) / biz_status_detail(홈택스 원문 필드)
 *  · 폐업 건은 유형·메일 제목에 [폐업사업장] 을 붙여 한눈에 구분한다.
 *  · no_mail: true 로 호출하면 시트에만 저장하고 메일은 보내지 않는다(배포 점검용).
 *
 * 2026-12-10 변경: 최신 접수가 항상 맨 위(2행)에 오도록 저장 방식을 바꿨다.
 *  · 기존 appendRow 는 맨 아래에 쌓여 오래된 순서로 보였다 → insertRowBefore(2) 후 2행에 쓴다.
 *  · 헤더는 1행 그대로 두고, 새 행만 2행에 끼워 넣어 아래 기존 행은 한 칸씩 밀린다.
 *
 * 2026-12-10 밤 변경(프론트 build 2026-12-10.8): 시트에는 업무에 쓰는 값만 남긴다.
 *  · 업종/주민등록번호 → 업종 (프론트가 주민등록번호를 보내지 않는다)
 *  · 상세데이터(JSON) 는 비운다 → Y열 이름을 비고 로 두고 값은 쓰지 않는다
 *  · 조회상태·진단은 "조회 6/17 성공 · 실패 1건" 같은 한 줄 요약(프론트에서 정리해 보낸다)
 *  · 메일 본문의 "업종/주민번호" 표기와 "JSON은 Y열에 저장" 안내를 없앴다.
 *  ※ 실제 배포본은 이 파일을 붙여넣어야 반영된다(시트 저장 자체는 그대로 동작).
 */

/** 새 행을 헤더(1행) 바로 아래 2행에 삽입한다 — 최신 접수가 항상 맨 위.
 *  (저장소 파일과 실제 배포본을 같게 유지하려면 이 함수는 한 줄 형태 그대로 둔다.) */
function insertNewRow(sheet,row){sheet.insertRowBefore(2);sheet.getRange(2,1,1,row.length).setValues([row]);}

var HEADERS_DETAIL = [
  "예상환급구간", "최근5년매출합계", "최근5년매입합계", "현금영수증매출", "현금영수증매입",
  "납부세액합계", "종합소득세납부서", "부가가치세납부서", "원천세납부서", "연도별상세",
  "신고도움·기장의무", "근로자인원", "조회상태·진단", "비고",
  "사업자상태", "폐업일자", "사업자상태 원문"
];
var MAIL_TO = "juneonepark@gmail.com,frinion22@gmail.com";
var GN_SHEET_ID = "1LtcCJcI1uHJR23ofdFOrX333ZsnfBVAFNgQgj8v44nE";
var GN_MAIL_TO = "juneonepark@gmail.com,frinion22@gmail.com,xavi4884@gmail.com";

function isClosedBiz(d) {
  return /폐업/.test(String((d && d.biz_status) || ""));
}

function handleGnPartnersConsult(data, now) {
  var receiptNo = data.receipt_no || ("GN-" + Utilities.formatDate(new Date(), "Asia/Seoul", "yyMMdd-HHmmss"));
  var row = [
    now,
    receiptNo,
    data.consult_type || "",
    data.owner_name || "",
    data.biz_name || "",
    data.phone || "",
    data.region || "",
    data.interest || "",
    data.inquiry || "",
    "접수완료"
  ];
  var nl = "\n";
  var subject = "[GN Partners 상담신청] [" + (data.consult_type || "일반") + "] " +
    (data.owner_name || "신규") + (data.biz_name ? " · " + data.biz_name : "");
  var body =
    "[GN Partners 온라인 상담 신청]" + nl + nl +
    "- 접수번호: " + receiptNo + nl +
    "- 구분: " + (data.consult_type || "-") + nl +
    "- 성함: " + (data.owner_name || "-") + nl +
    "- 상호/병원명: " + (data.biz_name || "-") + nl +
    "- 연락처: " + (data.phone || "-") + nl +
    "- 지역: " + (data.region || "-") + nl +
    "- 관심분야: " + (data.interest || "-") + nl +
    "- 문의내용: " + (data.inquiry || "-") + nl + nl +
    "접수일시: " + now + nl +
    "시트 바로가기: https://docs.google.com/spreadsheets/d/" + GN_SHEET_ID + "/edit";

  if (data.dry_run) {
    return json({ ok: true, dry_run: true, source: "gn_partners", receipt_no: receiptNo, row: row, subject: subject, mail_body: body });
  }

  var ss = SpreadsheetApp.openById(GN_SHEET_ID);
  var sheet = ss.getSheets()[0];
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(["접수일시", "접수번호", "컨설팅구분", "성함", "상호/병원명", "연락처", "지역", "관심분야", "문의내용", "상태"]);
  }
  sheet.insertRowBefore(2);
  sheet.getRange(2, 1, 1, row.length).setValues([row]);
  if (!data.no_mail) {
    try { MailApp.sendEmail(GN_MAIL_TO, subject, body); } catch (err) { /* 메일 실패해도 저장 유지 */ }
  }
  return json({ ok: true, saved: true, source: "gn_partners", receipt_no: receiptNo, no_mail: !!data.no_mail });
}

function doPost(e) {
  var data = {};
  try { data = JSON.parse((e && e.postData && e.postData.contents) || "{}"); } catch (err) { data = {}; }

  var now = Utilities.formatDate(new Date(), "Asia/Seoul", "yyyy-MM-dd HH:mm:ss");
  if (data.source === "gn_partners") {
    return handleGnPartnersConsult(data, now);
  }

  var sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  var row = [now].concat(buildRow(data));
  var subject = buildSubject(data);
  var body = buildBody(data, now);

  if (data.dry_run) {
    return json({ ok: true, dry_run: true, detail_headers: HEADERS_DETAIL, row: row, subject: subject, mail_body: body });
  }

  ensureDetailHeader(sheet);
  insertNewRow(sheet, row);
  if (!data.no_mail) {
    try { MailApp.sendEmail(MAIL_TO, subject, body); } catch (err) { /* 메일 실패해도 저장은 유지 */ }
  }
  return json({ ok: true, saved: true, row: row.length, closed: isClosedBiz(data), no_mail: !!data.no_mail });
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
    d.detail_json || "",
    d.biz_status || "",
    d.biz_closed_date || "",
    d.biz_status_detail || ""
  ];
}

function buildSubject(d) {
  var tail = d.est_range ? " · " + d.est_range : "";
  var tag = isClosedBiz(d) ? "[폐업사업장] " : "";
  return tag + "[프리니온 경정청구] " + (d.biz_name || "신규 접수") + " (" + (d.owner_name || "") + ")" + tail;
}

function buildBody(d, now) {
  var nl = "\n";
  var won = function (v) {
    var n = Number(v);
    if (isNaN(n) || n === 0) return "-";
    return n.toLocaleString("ko-KR") + "원";
  };
  var bizStatusLine = "- 사업자 상태: " + (d.biz_status || "미확인") +
    (d.biz_closed_date ? " (폐업일 " + d.biz_closed_date + ")" : "") + nl;
  var out =
    "[프리니온 경정청구 접수]" + nl + nl +
    "■ 접수 정보" + nl +
    "- 접수번호: " + (d.receipt_no || "") + nl +
    "- 유형: " + (d.corp_type || "") + nl +
    "- 상호명: " + (d.biz_name || "") + nl +
    "- 대표자: " + (d.owner_name || "") + nl +
    "- 연락처: " + (d.phone || "") + nl +
    "- 사업자번호: " + (d.biz_no || "-") + nl +
    bizStatusLine +
    (isClosedBiz(d) ? "※ 폐업 사업장 건입니다 — 과거 귀속분 경정청구 대상인지 확인하세요." + nl : "") +
    "- 이메일/주소: " + (d.email || "-") + nl +
    "- 업종: " + (d.industry || "-") + nl +
    "- 직원여부/메모: " + (d.has_employees || "-") + nl +
    "- 담당자코드: " + (d.ref_code || "-") + nl + nl;

  if (d.biz_status_detail) out += "- 사업자상태 원문(홈택스): " + d.biz_status_detail + nl + nl;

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
    out += nl;
  }

  out += "접수일시: " + now;
  return out;
}

function ensureDetailHeader(sheet) {
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(["접수일시", "접수번호", "유형", "대표자", "상호명", "사업자번호", "연락처",
      "이메일 / 사업장 주소", "업종", "직원여부", "추천코드"].concat(HEADERS_DETAIL));
    return;
  }
  if (sheet.getRange(1, 12).getValue() === "") {
    sheet.getRange(1, 12, 1, HEADERS_DETAIL.length).setValues([HEADERS_DETAIL]);
    return;
  }
  // 나중에 뒤에 붙인 열(Z~ 사업자상태 등)은 비어 있을 때만 채운다 — 기존 열은 건드리지 않는다.
  var width = Math.max(sheet.getLastColumn(), 11 + HEADERS_DETAIL.length);
  var headerRow = sheet.getRange(1, 12, 1, width - 11).getValues()[0];
  for (var i = 0; i < HEADERS_DETAIL.length; i++) {
    if (String(headerRow[i] || "") === "") {
      sheet.getRange(1, 12 + i).setValue(HEADERS_DETAIL[i]);
    }
  }
}

function json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
