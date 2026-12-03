/**
 * Thuật toán / Tổng quan module:
 * Động cơ sinh báo cáo tuân thủ PDF đa trang khổ A4 ngang (`841.89 x 595.28 pt`) có nhúng phông TrueType Unicode
 * `Noto Sans` (Regular/Bold, `{ subset: true }`) bằng `pdf-lib` + `@pdf-lib/fontkit` cho `@sda/worker` (BUG-12):
 * - Bảo toàn 100% dấu tiếng Việt sắc nét (`ă â đ ê ô ơ ư ế ệ ợ ữ ỹ`) cùng `—`, `•`, `₫` (không biến ký tự thành `?`).
 * - Đồng bộ hoàn toàn cấu trúc bảng biểu, tiêu đề cột thân thiện (`header`) và dàn trang đa dòng không giới hạn 55 dòng với `@sda/api`.
 */
import { PDFDocument, rgb } from 'pdf-lib';
import { embedUnicodePdfFonts, sanitizeUnicodePdfText } from './unicode-pdf-font.helper.js';

export interface PdfExportColumn {
  key: string;
  header: string;
}

const PAGE_WIDTH_PT = 841.89;
const PAGE_HEIGHT_PT = 595.28;
const MARGIN_PT = 36;

/**
 * Thuật toán: Chuyển tự tiếng Việt Unicode NFD sang ASCII in được (dùng làm fallback khi thiếu tệp phông `.ttf` hoặc cho kiểm thử tương thích).
 */
export function escapePdfTextLine(input: string): string {
  const asciiFolded = input
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/gu, '')
    .replace(/đ/gu, 'd')
    .replace(/Đ/gu, 'D')
    .replace(/[\r\n\t]+/gu, ' ')
    .replace(/[^\x20-\x7E]/gu, '?');
  return asciiFolded.replace(/\\/gu, '\\\\').replace(/\(/gu, '\\(').replace(/\)/gu, '\\)');
}

function sanitizeAsciiFallback(text: string): string {
  if (!text) return '';
  return text
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/gu, '')
    .replace(/[đĐ]/gu, (c) => (c === 'đ' ? 'd' : 'D'))
    .replace(/[^\x20-\x7E]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();
}

function normalizeColumns(columns: ReadonlyArray<string | PdfExportColumn>): PdfExportColumn[] {
  return columns.map((col) =>
    typeof col === 'string' ? { key: col, header: col } : { key: col.key, header: col.header },
  );
}

/**
 * Thuật toán: Ngắt dòng văn bản ô bảng PDF theo chiều rộng thực của phông Unicode kết hợp tìm kiếm nhị phân `O(L log L)` cho chuỗi dài (SHA-256, UUID).
 */
function wrapPdfCellText(
  rawText: string,
  measureWidth: (candidate: string) => number,
  maxWidth: number,
  normalizeText: (input: string) => string,
): string[] {
  const cleaned = normalizeText(rawText);
  if (!cleaned) return [''];
  if (measureWidth(cleaned) <= maxWidth) return [cleaned];

  const lines: string[] = [];
  const words = cleaned.split(' ');
  let current = '';

  const splitLongToken = (token: string): void => {
    const chars = Array.from(token);
    let offset = 0;
    while (offset < chars.length) {
      let lo = 1;
      let hi = chars.length - offset;
      let best = 1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        if (measureWidth(chars.slice(offset, offset + mid).join('')) <= maxWidth) {
          best = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      const chunk = chars.slice(offset, offset + best).join('');
      offset += best;
      if (offset < chars.length) {
        lines.push(chunk);
      } else {
        current = chunk;
      }
    }
  };

  for (const word of words) {
    if (!word) continue;
    const candidate = current ? `${current} ${word}` : word;
    if (measureWidth(candidate) <= maxWidth) {
      current = candidate;
      continue;
    }
    if (current) {
      lines.push(current);
      current = '';
    }
    if (measureWidth(word) <= maxWidth) {
      current = word;
    } else {
      splitLongToken(word);
    }
  }

  if (current.length > 0 || lines.length === 0) {
    lines.push(current);
  }
  return lines;
}

/**
 * Thuật toán: Sinh tài liệu PDF đa trang khổ A4 ngang với phông `Noto Sans` Unicode tiếng Việt nhúng (`pdf-lib` + `@pdf-lib/fontkit`).
 */
export async function buildMultiPagePdfReport(
  reportTitle: string,
  rawColumns: ReadonlyArray<string | PdfExportColumn>,
  rows: Record<string, unknown>[],
  generatedAt: Date,
  serializeCell: (value: unknown) => string,
): Promise<Buffer> {
  const columns = normalizeColumns(rawColumns);
  const pdfDoc = await PDFDocument.create();
  const { font, fontBold, isUnicode, supportedCodePoints } = await embedUnicodePdfFonts(pdfDoc);
  const normalizeText = isUnicode
    ? (input: string) => sanitizeUnicodePdfText(input, supportedCodePoints)
    : sanitizeAsciiFallback;

  const usableWidth = PAGE_WIDTH_PT - MARGIN_PT * 2;
  const bodyFontSize = 7;
  const lineHeight = 9.5;
  const colWidth = usableWidth / Math.max(1, columns.length);
  const maxCellWidth = Math.max(18, colWidth - 8);
  const maxHeaderWidth = Math.max(18, colWidth - 8);

  const wrappedHeaders = columns.map((col) =>
    wrapPdfCellText(
      col.header,
      (s) => fontBold.widthOfTextAtSize(s, 7.5),
      maxHeaderWidth,
      normalizeText,
    ).slice(0, 2),
  );
  const headerLineCount = Math.max(1, ...wrappedHeaders.map((h) => h.length));
  const headerBarHeight = Math.max(18, headerLineCount * 9.5 + 6);
  const maxPageBodyHeight = PAGE_HEIGHT_PT - MARGIN_PT * 2 - 34 - headerBarHeight - 16;
  const maxLinesPerSingleSlice = Math.max(1, Math.floor((maxPageBodyHeight - 6) / lineHeight));

  interface LaidOutRow {
    cells: string[][];
    height: number;
    recordIndex: number;
  }

  const laidOutRows: LaidOutRow[] = [];
  for (let idx = 0; idx < rows.length; idx += 1) {
    const row = rows[idx];
    if (!row) continue;
    const wrappedCells = columns.map((col) =>
      wrapPdfCellText(
        serializeCell(row[col.key]),
        (s) => font.widthOfTextAtSize(s, bodyFontSize),
        maxCellWidth,
        normalizeText,
      ),
    );
    const totalCellLines = Math.max(1, ...wrappedCells.map((c) => c.length));
    for (let offset = 0; offset < totalCellLines; offset += maxLinesPerSingleSlice) {
      const slicedCells = wrappedCells.map((c) => c.slice(offset, offset + maxLinesPerSingleSlice));
      const sliceLines = Math.max(1, ...slicedCells.map((c) => c.length));
      laidOutRows.push({
        cells: slicedCells,
        height: Math.max(16, sliceLines * lineHeight + 6),
        recordIndex: idx,
      });
    }
  }

  const pages: LaidOutRow[][] = [];
  let currentPageRows: LaidOutRow[] = [];
  let usedBodyHeight = 0;
  for (const item of laidOutRows) {
    if (currentPageRows.length > 0 && usedBodyHeight + item.height > maxPageBodyHeight) {
      pages.push(currentPageRows);
      currentPageRows = [];
      usedBodyHeight = 0;
    }
    currentPageRows.push(item);
    usedBodyHeight += item.height;
  }
  if (currentPageRows.length > 0 || pages.length === 0) {
    pages.push(currentPageRows);
  }

  const cleanTitle = normalizeText(reportTitle);
  const generatedIso = generatedAt.toISOString();

  for (let pageIdx = 0; pageIdx < pages.length; pageIdx += 1) {
    const page = pdfDoc.addPage([PAGE_WIDTH_PT, PAGE_HEIGHT_PT]);
    let y = PAGE_HEIGHT_PT - MARGIN_PT;

    page.drawText(cleanTitle, {
      x: MARGIN_PT,
      y: y - 14,
      size: 13,
      font: fontBold,
      color: rgb(0.08, 0.14, 0.28),
    });

    const pageMeta = `Page ${pageIdx + 1} of ${pages.length} | Total Records: ${rows.length} | Generated: ${generatedIso}`;
    page.drawText(pageMeta, {
      x: PAGE_WIDTH_PT - MARGIN_PT - 330,
      y: y - 14,
      size: 8,
      font,
      color: rgb(0.4, 0.45, 0.5),
    });

    y -= 30;

    page.drawRectangle({
      x: MARGIN_PT,
      y: y - headerBarHeight + 4,
      width: usableWidth,
      height: headerBarHeight,
      color: rgb(0.12, 0.18, 0.3),
    });

    wrappedHeaders.forEach((hLines, colIdx) => {
      hLines.forEach((hLine, lineIdx) => {
        page.drawText(hLine, {
          x: MARGIN_PT + colIdx * colWidth + 4,
          y: y - 8 - lineIdx * 9.5,
          size: 7.5,
          font: fontBold,
          color: rgb(1, 1, 1),
        });
      });
    });

    y -= headerBarHeight;

    const pageItems = pages[pageIdx] ?? [];
    if (pageItems.length === 0) {
      page.drawText('(Không có bản ghi phù hợp với phạm vi lọc được yêu cầu)', {
        x: MARGIN_PT + 4,
        y: y - 12,
        size: 8,
        font,
        color: rgb(0.4, 0.45, 0.5),
      });
    } else {
      for (const item of pageItems) {
        if (item.recordIndex % 2 === 0) {
          page.drawRectangle({
            x: MARGIN_PT,
            y: y - item.height + 3,
            width: usableWidth,
            height: item.height,
            color: rgb(0.96, 0.97, 0.98),
          });
        }

        item.cells.forEach((cellLines, colIdx) => {
          cellLines.forEach((lineText, lineIdx) => {
            if (!lineText) return;
            page.drawText(lineText, {
              x: MARGIN_PT + colIdx * colWidth + 4,
              y: y - 8 - lineIdx * lineHeight,
              size: bodyFontSize,
              font,
              color: rgb(0.15, 0.15, 0.15),
            });
          });
        });

        y -= item.height;
      }
    }

    page.drawText('CONFIDENTIAL - SECURE DOCUMENT ACCESS COMPLIANCE REPORT - TAMPER EVIDENT', {
      x: MARGIN_PT,
      y: MARGIN_PT - 15,
      size: 7,
      font,
      color: rgb(0.5, 0.55, 0.6),
    });
  }

  return Buffer.from(await pdfDoc.save());
}
