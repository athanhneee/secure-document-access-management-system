import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PDFDocument } from 'pdf-lib';
import { AppErrorCode } from '../../../packages/contracts/dist/error-codes.js';
import {
  embedUnicodePdfFonts,
  sanitizeUnicodePdfText,
} from '../dist/config/unicode-pdf-font.helper.js';
import { OfficeConverterService } from '../dist/modules/documents/office-converter.service.js';
import {
  renderSanitizedTextToPdf,
  toWinAnsiSafeText,
} from '../dist/modules/documents/office-fallback-pdf.js';
import {
  decodeXmlEntities,
  extractOfficeFallbackText,
  parseXlsxColumnIndex,
} from '../dist/modules/documents/office-ooxml-extractor.helper.js';
import { WatermarkEngineService } from '../dist/modules/watermarks/watermark-engine.service.js';
import { createZipBuffer } from './helpers/zip-builder.mjs';
import { withMockGotenbergServer } from './helpers/document-delivery-mocks.mjs';

test('OfficeConverter — blocks VBA macros with OFFICE_MACRO_BLOCKED', async () => {
  const converter = new OfficeConverterService();
  const macroDocx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'word/document.xml',
      content:
        '<w:document><w:body><w:p><w:r><w:t>Macro Document</w:t></w:r></w:p></w:body></w:document>',
    },
    { name: 'word/vbaProject.bin', content: Buffer.from('DANGEROUS MACRO BINARY PAYLOAD') },
  ]);

  await assert.rejects(
    async () => {
      await converter.convertOfficeToPdf(macroDocx, 'invoice.docx');
    },
    (err) => err.getResponse?.()?.errorCode === AppErrorCode.OFFICE_MACRO_BLOCKED,
  );
});

test('OfficeConverter — blocks Excel macro workbook vbaData.xml', async () => {
  const converter = new OfficeConverterService();
  const macroXlsx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    { name: 'xl/workbook.xml', content: '<workbook></workbook>' },
    { name: 'xl/vbaData.xml', content: '<vbaData></vbaData>' },
  ]);

  await assert.rejects(
    async () => {
      await converter.convertOfficeToPdf(macroXlsx, 'budget.xlsx');
    },
    (err) => err.getResponse?.()?.errorCode === AppErrorCode.OFFICE_MACRO_BLOCKED,
  );
});

test('OfficeConverter — detects corrupt file with OFFICE_CONVERSION_FAILED', async () => {
  const converter = new OfficeConverterService();
  const corruptBuffer = Buffer.from('completely invalid non-zip content 123456');

  await assert.rejects(
    async () => {
      await converter.convertOfficeToPdf(corruptBuffer, 'corrupt.docx');
    },
    (err) => err.getResponse?.()?.errorCode === AppErrorCode.OFFICE_CONVERSION_FAILED,
  );
});

test('OfficeConverter — converts safe DOCX to clean printable PDF', async () => {
  const converter = new OfficeConverterService();
  const safeDocx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'word/document.xml',
      content:
        '<w:document><w:body><w:p><w:r><w:t>Quarterly Financial Results</w:t></w:r></w:p><w:p><w:r><w:t>Revenue exceeded target by 15%.</w:t></w:r></w:p></w:body></w:document>',
    },
  ]);

  const pdfBuffer = await converter.convertOfficeToPdf(safeDocx, 'quarterly.docx');
  assert.ok(pdfBuffer.length > 0);
  const loaded = await PDFDocument.load(pdfBuffer);
  assert.ok(loaded.getPageCount() >= 1, 'Converted PDF must have at least 1 page');
});

test('OfficeConverter — converts safe DOCX via Gotenberg container when service is available', async () => {
  const mockGotenbergPdf = await PDFDocument.create();
  mockGotenbergPdf.addPage([595.28, 841.89]);
  const mockPdfBytes = Buffer.from(await mockGotenbergPdf.save());

  let receivedRequest = false;
  let receivedPath = '';
  let receivedContentType = '';

  await withMockGotenbergServer(
    (req, res) => {
      receivedRequest = true;
      receivedPath = req.url || '';
      receivedContentType = req.headers['content-type'] || '';
      if (req.url === '/forms/libreoffice/convert' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/pdf' });
        res.end(mockPdfBytes);
      } else {
        res.writeHead(404);
        res.end();
      }
    },
    async ({ converter }) => {
      const safeDocx = createZipBuffer([
        { name: '[Content_Types].xml', content: '<Types></Types>' },
        {
          name: 'word/document.xml',
          content:
            '<w:document><w:body><w:p><w:r><w:t>Financial Report 2026</w:t></w:r></w:p></w:body></w:document>',
        },
      ]);

      const resultPdf = await converter.convertOfficeToPdf(safeDocx, 'annual_report.docx');
      assert.ok(receivedRequest, 'Gotenberg server must receive conversion request');
      assert.equal(receivedPath, '/forms/libreoffice/convert');
      assert.ok(receivedContentType.includes('multipart/form-data'));
      assert.ok(resultPdf.length > 0);

      const loaded = await PDFDocument.load(resultPdf);
      assert.equal(loaded.getPageCount(), 1);
    },
  );
});

test('OfficeConverter — falls back gracefully to internal engine when Gotenberg returns 500', async () => {
  await withMockGotenbergServer(
    (_req, res) => {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('Internal LibreOffice Failure');
    },
    async ({ converter }) => {
      const safeDocx = createZipBuffer([
        { name: '[Content_Types].xml', content: '<Types></Types>' },
        {
          name: 'word/document.xml',
          content:
            '<w:document><w:body><w:p><w:r><w:t>Quarterly Financial Results</w:t></w:r></w:p></w:body></w:document>',
        },
      ]);

      const resultPdf = await converter.convertOfficeToPdf(safeDocx, 'fallback_report.docx');
      assert.ok(resultPdf.length > 0);
      const loaded = await PDFDocument.load(resultPdf);
      assert.ok(loaded.getPageCount() >= 1);
    },
  );
});

test('OfficeConverter — falls back gracefully when Gotenberg service is offline (ECONNREFUSED)', async () => {
  const mockConfig = {
    get(key) {
      if (key === 'GOTENBERG_URL') return 'http://127.0.0.1:59998';
      if (key === 'GOTENBERG_ENABLED') return true;
      return undefined;
    },
  };

  const converter = new OfficeConverterService(mockConfig);
  const safeDocx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'word/document.xml',
      content:
        '<w:document><w:body><w:p><w:r><w:t>Offline Gotenberg Fallback</w:t></w:r></w:p></w:body></w:document>',
    },
  ]);

  const resultPdf = await converter.convertOfficeToPdf(safeDocx, 'offline_report.docx');
  assert.ok(resultPdf.length > 0);
  const loaded = await PDFDocument.load(resultPdf);
  assert.ok(loaded.getPageCount() >= 1);
});

test('OfficeConverter — blocks macro before attempting Gotenberg conversion (pre-flight security)', async () => {
  let requestMade = false;
  await withMockGotenbergServer(
    (_req, res) => {
      requestMade = true;
      res.writeHead(200);
      res.end();
    },
    async ({ converter }) => {
      const macroDocx = createZipBuffer([
        { name: '[Content_Types].xml', content: '<Types></Types>' },
        { name: 'word/document.xml', content: '<w:document></w:document>' },
        { name: 'word/vbaProject.bin', content: Buffer.from('MACRO_PAYLOAD') },
      ]);

      await assert.rejects(
        async () => {
          await converter.convertOfficeToPdf(macroDocx, 'exploit.docx');
        },
        (err) => err.getResponse?.()?.errorCode === AppErrorCode.OFFICE_MACRO_BLOCKED,
      );

      assert.equal(
        requestMade,
        false,
        'Security pre-check must reject macro before calling Gotenberg',
      );
    },
  );
});

test('OOXML extractor — decodes decimal & hex XML entities in one pass and blocks invalid codepoints', () => {
  assert.equal(
    decodeXmlEntities('<t>M&#227; b&#7897; ph&#7853;n (VN&#272;) &amp; &#x1ED9;&#X0110;</t>'),
    'Mã bộ phận (VNĐ) & ộĐ',
  );
  // Chống giải mã kép: &amp;#227; phải giữ nguyên chuỗi ký tự '&#227;', không giải mã thành 'ã'.
  assert.equal(
    decodeXmlEntities('<t>&amp;#227; &amp;lt;script&amp;gt;</t>'),
    '&#227; &lt;script&gt;',
  );
  // Loại bỏ an toàn NUL, ký tự điều khiển C0/C1, surrogate UTF-16, noncharacter và vượt ngưỡng 0x10FFFF.
  assert.equal(
    decodeXmlEntities(
      '<t>Safe&#0;&#7;&#x1f;&#127;&#x85;&#xD800;&#xDFFF;&#xFFFE;&#xFFFF;&#x110000;&#999999999999999;Text&#00000065;</t>',
    ),
    'SafeTextA',
  );
});

test('OOXML extractor — aligns XLSX columns across empty, self-closing, sparse, and multi-letter cell refs with DoS cap', async () => {
  assert.equal(parseXlsxColumnIndex('A1'), 0);
  assert.equal(parseXlsxColumnIndex('E7'), 4);
  assert.equal(parseXlsxColumnIndex('Z1'), 25);
  assert.equal(parseXlsxColumnIndex('AA1'), 26);
  assert.equal(parseXlsxColumnIndex('XFD1'), 16_383);
  assert.equal(parseXlsxColumnIndex('XFE1'), null);
  assert.equal(parseXlsxColumnIndex('A0'), null);
  assert.equal(parseXlsxColumnIndex('INVALID'), null);

  const sheetXml = [
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>',
    '<row r="1">',
    '<c r="A1" t="inlineStr"><is><t>M&#227; b&#7897; ph&#7853;n</t></is></c>',
    '<c r="B1" t="inlineStr"><is><t>T&#234;n ph&#242;ng ban</t></is></c>',
    '<c r="C1" t="inlineStr"><is><t>Qu&#7843;n l&#253;</t></is></c>',
    '<c r="D1" t="inlineStr"><is><t>Email</t></is></c>',
    '<c r="E1" t="inlineStr"><is><t>Ng&#226;n s&#225;ch (VN&#272;)</t></is></c>',
    '<c r="F1" t="inlineStr"><is><t>Ph&#226;n lo&#7841;i</t></is></c>',
    '</row>',
    // Hàng tổng hợp với ô rỗng tự đóng <c .../> và ô trống mở-đóng, cộng ô trailing trống và ô ngoài biên chống DoS
    '<row r="2">',
    '<c r="A2" t="inlineStr"><is><t>SUM</t></is></c>',
    '<c r="B2" t="inlineStr"><is><t>T&#7892;NG C&#7896;NG</t></is></c>',
    '<c r="C2" s="6"/>',
    '<c r="D2" s="6" t="inlineStr"></c>',
    '<c r="E2"><f>SUM(E1:E1)</f><v>6420000000</v></c>',
    '<c r="F2" t="inlineStr"><is><t>CH&#7880; BG&#272; &amp; KTT</t></is></c>',
    '<c r="G2" s="1"/>',
    '<c r="XFD2" t="inlineStr"><is><t>DOS_OUT_OF_CAP</t></is></c>',
    '</row>',
    // Hàng thưa bỏ hoàn toàn thẻ C3, D3 khỏi XML + hàng tự đóng rỗng trước đó
    '<row r="3"/>',
    '<row r="4">',
    '<c r="A4" t="inlineStr"><is><t>SPARSE</t></is></c>',
    '<c r="E4" t="n"><v>90000000</v></c>',
    '</row>',
    // Hàng tối giản không có thuộc tính r="..." kèm ô tự đóng
    '<row><c t="s"><v>0</v></c><c/><c t="s"><v>1</v></c></row>',
    '</sheetData></worksheet>',
  ].join('');

  const xlsxBuf = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'xl/sharedStrings.xml',
      content:
        '<sst><si><t>Ch&#7881; ti&#234;u 1</t></si><si><t>Ho&#224;n t&#7845;t</t></si></sst>',
    },
    { name: 'xl/worksheets/sheet1.xml', content: sheetXml },
  ]);

  const extracted = await extractOfficeFallbackText(xlsxBuf, 'budget_q4.xlsx');
  const rows = extracted.split('\n');
  assert.equal(rows.length, 4);
  assert.equal(
    rows[0],
    '| Mã bộ phận | Tên phòng ban | Quản lý | Email | Ngân sách (VNĐ) | Phân loại |',
  );
  assert.equal(rows[1], '| SUM | TỔNG CỘNG |  |  | 6420000000 | CHỈ BGĐ & KTT |');
  assert.equal(rows[2], '| SPARSE |  |  |  | 90000000 |');
  assert.equal(rows[3], '| Chỉ tiêu 1 |  | Hoàn tất |');
  assert.ok(!extracted.includes('DOS_OUT_OF_CAP'), 'Out-of-cap columns must be ignored safely');
  assert.ok(!extracted.includes('&#'), 'No raw numeric XML entities should remain');

  // Bảng XLSX >= 6 cột phải tự động kết xuất lưới A4 ngang (width > height) rõ nét không lỗi font
  const xlsxPdf = await PDFDocument.load(
    await renderSanitizedTextToPdf('budget_q4.xlsx', extracted, 20),
  );
  assert.equal(xlsxPdf.getPageCount(), 1);
  const { width, height } = xlsxPdf.getPage(0).getSize();
  assert.ok(
    width > height,
    `Wide 6+ col XLSX table must use A4 Landscape (got ${width}x${height})`,
  );
});

test('OOXML extractor & fallback PDF — preserves PPTX paragraphs, paginates 1 slide per page, and transliterates bullets/dashes without ?', async () => {
  assert.equal(
    toWinAnsiSafeText(
      '• Dự án “Project Lotus” — Tỉ lệ ≤ 1,50 lần, vốn 273 tỷ ₫ (65% × 420 tỷ) → Đạt…',
    ),
    '- Du an "Project Lotus" - Ti le <= 1,50 lan, von 273 ty VND (65% x 420 ty) -> Dat...',
  );

  const pptxBuf = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'ppt/slides/slide1.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>PHƯƠNG ÁN M&amp;A</a:t></a:r></a:p><a:p><a:r><a:t>Dự án "Project Lotus" — Trình HĐQT</a:t></a:r></a:p></p:txBody></p:sp><p:sp><p:txBody><a:p><a:pPr algn="ctr"/></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
    {
      name: 'ppt/slides/slide2.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>• Đợt 1 — 20%</a:t></a:r><a:br/><a:r><a:t>• Đợt 2 — 65%</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
    {
      name: 'ppt/slides/slide3.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:graphicFrame><a:graphic><a:graphicData><a:tbl><a:tr><a:tc><a:txBody><a:p><a:r><a:t>Nguồn vốn</a:t></a:r></a:p></a:txBody></a:tc><a:tc><a:txBody><a:p><a:r><a:t>103 tỷ VNĐ</a:t></a:r></a:p></a:txBody></a:tc></a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame></p:spTree></p:cSld></p:sld>',
    },
    {
      name: 'ppt/slides/slide4.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Kiến nghị phê duyệt</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
  ]);

  const extracted = await extractOfficeFallbackText(pptxBuf, 'project_lotus.pptx');
  const slides = extracted.split('\f');
  assert.equal(slides.length, 4, 'PPTX extractor must separate 4 slides with form-feed \\f');
  assert.equal(
    slides[0],
    '[Slide 1]\nPHƯƠNG ÁN M&A\nDự án "Project Lotus" — Trình HĐQT',
    'Slide 1 must preserve paragraph line breaks and skip empty decorative paragraphs',
  );
  assert.equal(
    slides[1],
    '[Slide 2]\n• Đợt 1 — 20%\n• Đợt 2 — 65%',
    'Slide 2 must preserve soft <a:br/> line breaks',
  );
  assert.equal(slides[2], '[Slide 3]\n| Nguồn vốn | 103 tỷ VNĐ |');

  const safeAscii = toWinAnsiSafeText(extracted.replaceAll('\f', '\n'));
  assert.ok(!safeAscii.includes('?'), `Unexpected ? in transliterated output: ${safeAscii}`);

  const pdfBytes = await renderSanitizedTextToPdf('project_lotus.pptx', extracted, 50);
  const pdfDoc = await PDFDocument.load(pdfBytes);
  assert.equal(pdfDoc.getPageCount(), 4, '4-slide PPTX must render as exactly 4 PDF pages');

  // Chốt chặn DoS: chuỗi hàng nghìn ký tự \f không được tạo quá maxPages
  const floodedContent = Array.from({ length: 100 }, (_, i) => `Slide ${i + 1}`).join('\f');
  const cappedPdf = await PDFDocument.load(
    await renderSanitizedTextToPdf('flood.pptx', `${'\f'.repeat(500)}${floodedContent}`, 5),
  );
  assert.equal(cappedPdf.getPageCount(), 5, 'renderSanitizedTextToPdf must enforce maxPages cap');
});

test('OOXML extractor & Unicode NotoSans fallback PDF — preserves <a:buChar>, Vietnamese diacritics, symbol fallbacks, and watermark overlay', async () => {
  const probeDoc = await PDFDocument.create();
  const embedded = await embedUnicodePdfFonts(probeDoc);
  assert.equal(embedded.isUnicode, true, 'NotoSans Unicode font must load in workspace');

  const sanitized = sanitizeUnicodePdfText(
    '• Dự án “Project Lotus” — Tỉ lệ ≤ 1,50 lần (273 tỷ ₫) → Đạt ✓',
    embedded.supportedCodePoints,
  );
  assert.ok(sanitized.includes('Dự án'), 'Must preserve Vietnamese diacritics');
  assert.ok(sanitized.includes('•'), 'Must preserve bullet glyph supported by NotoSans');
  assert.ok(sanitized.includes('—'), 'Must preserve em-dash glyph supported by NotoSans');
  assert.ok(
    sanitized.includes('<=') && sanitized.includes('->'),
    'Must transliterate missing math/arrow glyphs',
  );
  assert.ok(!sanitized.includes('?'), `Unexpected ? in sanitized Unicode text: ${sanitized}`);

  const buCharPptx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    {
      name: 'ppt/slides/slide1.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:pPr><a:buChar char="•"/></a:pPr><a:r><a:t>Mục tiêu M&amp;A 2026 — 2027</a:t></a:r></a:p><a:p><a:pPr><a:buChar char="•"/></a:pPr><a:r><a:t>• Không nhân đôi dấu đầu dòng</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
    {
      name: 'ppt/slides/slide2.xml',
      content:
        '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Ngưỡng nợ/VCSH ≤ 1,50 lần → An toàn</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
  ]);

  const extracted = await extractOfficeFallbackText(buCharPptx, 'buchar.pptx');
  const slides = extracted.split('\f');
  assert.equal(slides.length, 2);
  assert.equal(slides[0], '[Slide 1]\n• Mục tiêu M&A 2026 — 2027\n• Không nhân đôi dấu đầu dòng');

  const converter = new OfficeConverterService();
  const convertedPdf = await converter.convertOfficeToPdf(buCharPptx, 'buchar.pptx');
  const wmEngine = new WatermarkEngineService();
  const wmResult = await wmEngine.applyWatermarkToPdf(
    convertedPdf,
    { id: 1n, username: 'owner.demo', fullName: 'Chủ sở hữu Mẫu', employeeCode: 'EMP-004' },
    {
      id: '00000000-0000-0000-0000-000000000004',
      documentCode: 'DOC-TC-2026-004',
      title: 'Phương án M&A',
      classificationCode: 'TOP_SECRET',
      classificationName: 'Tuyệt mật',
      classificationRank: 4,
      requireWatermark: true,
    },
    {
      id: 3n,
      template_text: 'TOP SECRET | {username} | {documentCode} | {shortToken}',
      opacity_percent: 38,
      rotation_degrees: -35,
      font_size: 14,
      color_hex: '#7F1D1D',
      include_qr_code: true,
      is_visible: true,
    },
  );
  assert.equal(wmResult.pageCount, 2, 'Watermarked fallback PPTX must retain all slide pages');
  const loadedWm = await PDFDocument.load(wmResult.watermarkedBuffer);
  assert.equal(loadedWm.getPageCount(), 2);
});
