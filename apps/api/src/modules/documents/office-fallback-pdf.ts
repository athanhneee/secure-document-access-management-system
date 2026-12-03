/**
 * @module OfficeFallbackPdf
 * Thuật toán: Kết xuất tài liệu Office sang PDF qua máy khách HTTP Gotenberg có cắt ngưỡng thời gian (`AbortController`)
 * và kiểm tra chữ ký ma thuật `%PDF`, kết hợp bộ dựng PDF A4 phân trang tự động ngắt dòng (word-wrap không cắt cụt)
 * và vẽ khung lưới bảng biểu (`| ... |`) bằng `pdf-lib`.
 */
import type { Logger } from '@nestjs/common';
import { PDFDocument, type PDFPage, rgb } from 'pdf-lib';
import {
  embedUnicodePdfFonts,
  sanitizeUnicodePdfText,
} from '../../config/unicode-pdf-font.helper.js';

/**
 * Thuật toán: Gửi biểu mẫu đa phần (`multipart/form-data`) tới `/forms/libreoffice/convert` của Gotenberg
 * kèm `AbortController` giới hạn tối đa `min(timeoutMs, 8000)` ms và xác thực 4 byte đầu `%PDF`.
 */
export async function convertWithGotenberg(
  gotenbergUrl: string,
  gotenbergEnabled: boolean,
  officeBuffer: Buffer,
  filename: string,
  timeoutMs: number,
  logger: Logger,
): Promise<Buffer | null> {
  if (!gotenbergEnabled || !gotenbergUrl) {
    return null;
  }

  try {
    const endpoint = `${gotenbergUrl.replace(/\/+$/, '')}/forms/libreoffice/convert`;
    const formData = new FormData();
    const slice = officeBuffer.buffer.slice(
      officeBuffer.byteOffset,
      officeBuffer.byteOffset + officeBuffer.byteLength,
    ) as ArrayBuffer;
    formData.append('files', new Blob([slice]), filename);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(timeoutMs, 8_000));

    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      });

      if (!response.ok) {
        logger.warn(
          `Gotenberg conversion returned HTTP ${response.status} for ${filename}. Falling back to internal engine.`,
        );
        return null;
      }

      const pdfBuffer = Buffer.from(await response.arrayBuffer());
      if (pdfBuffer.length < 4 || pdfBuffer.subarray(0, 4).toString('ascii') !== '%PDF') {
        logger.warn(`Gotenberg response for ${filename} is not a valid PDF.`);
        return null;
      }

      return pdfBuffer;
    } finally {
      clearTimeout(timer);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logger.debug(
      `Gotenberg conversion unavailable for ${filename} (${msg}). Falling back to internal engine.`,
    );
    return null;
  }
}

interface WrappedDisplayLine {
  text: string;
  isTableRow: boolean;
  isSectionHeading: boolean;
}

type ParsedSectionBlock =
  { kind: 'table'; rows: string[][]; colCount: number } | { kind: 'text'; lines: string[] };

const MAX_FALLBACK_PDF_PAGES = 200;
const MAX_GRID_TABLE_COLUMNS = 16;
const PORTRAIT_PAGE_WIDTH = 595.28;
const PORTRAIT_PAGE_HEIGHT = 841.89;
const LANDSCAPE_PAGE_WIDTH = 841.89;
const LANDSCAPE_PAGE_HEIGHT = 595.28;
const PORTRAIT_MARGIN_X = 40;
const LANDSCAPE_MARGIN_X = 32;
const FALLBACK_MIN_CONTENT_Y = 44;

function parsePipeTableCells(rawLine: string): string[] | null {
  const trimmed = rawLine.trim();
  if (!trimmed.startsWith('| ') || !trimmed.endsWith(' |') || trimmed.length < 4) {
    return null;
  }
  return trimmed.slice(2, -2).split(' | ');
}

function parseSectionBlocks(
  section: string,
  normalizeText: (input: string) => string,
): ParsedSectionBlock[] {
  const blocks: ParsedSectionBlock[] = [];
  let pendingTableRows: string[][] = [];
  let pendingTextLines: string[] = [];

  const flushTable = (): void => {
    if (pendingTableRows.length === 0) return;
    const colCount = pendingTableRows.reduce((max, row) => Math.max(max, row.length), 0);
    const normalizedRows = pendingTableRows.map((row) =>
      row.length < colCount ? [...row, ...Array<string>(colCount - row.length).fill('')] : row,
    );
    blocks.push({ kind: 'table', rows: normalizedRows, colCount });
    pendingTableRows = [];
  };

  const flushText = (): void => {
    if (pendingTextLines.length === 0) return;
    blocks.push({ kind: 'text', lines: pendingTextLines });
    pendingTextLines = [];
  };

  for (const rawLine of section.split('\n')) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const rawCells = parsePipeTableCells(trimmed);
    if (rawCells && rawCells.length >= 2 && rawCells.length <= MAX_GRID_TABLE_COLUMNS) {
      flushText();
      const cleanedCells = rawCells.map((cell) => normalizeText(cell));
      if (cleanedCells.some((cell) => cell.length > 0)) {
        pendingTableRows.push(cleanedCells);
      }
      continue;
    }
    flushTable();
    const safe = normalizeText(trimmed);
    if (safe) {
      pendingTextLines.push(safe);
    }
  }
  flushTable();
  flushText();
  return blocks;
}

function splitTokenToWidth(
  token: string,
  measureWidth: (candidate: string) => number,
  maxWidth: number,
): string[] {
  const chunks: string[] = [];
  let offset = 0;
  while (offset < token.length) {
    let lo = 1;
    let hi = token.length - offset;
    let best = 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (measureWidth(token.slice(offset, offset + mid)) <= maxWidth) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    chunks.push(token.slice(offset, offset + best));
    offset += best;
  }
  return chunks;
}

function wrapTextToWidth(
  safeText: string,
  measureWidth: (candidate: string) => number,
  maxWidth: number,
): string[] {
  if (!safeText) return [''];
  if (measureWidth(safeText) <= maxWidth) return [safeText];

  const output: string[] = [];
  const words = safeText.split(/\s+/u);
  let current = '';
  for (const word of words) {
    if (!word) continue;
    const candidate = current ? `${current} ${word}` : word;
    if (measureWidth(candidate) <= maxWidth) {
      current = candidate;
    } else {
      if (current) {
        output.push(current);
        current = '';
      }
      if (measureWidth(word) <= maxWidth) {
        current = word;
      } else {
        const parts = splitTokenToWidth(word, measureWidth, maxWidth);
        for (let i = 0; i < parts.length - 1; i += 1) {
          const chunk = parts[i];
          if (chunk) output.push(chunk);
        }
        current = parts[parts.length - 1] ?? '';
      }
    }
  }
  if (current || output.length === 0) output.push(current);
  return output;
}

function wrapContentLines(
  rawLines: readonly string[],
  measureLineWidth: (text: string, isSectionHeading: boolean) => number,
  maxWidth: number,
): WrappedDisplayLine[] {
  const output: WrappedDisplayLine[] = [];
  for (const safe of rawLines) {
    if (!safe) continue;
    const isTableRow = safe.startsWith('| ') && safe.endsWith(' |');
    const isSectionHeading = /^\[(?:Slide|Sheet)\s+\d+\]$/u.test(safe);
    const wrapped = wrapTextToWidth(
      safe,
      (candidate) => measureLineWidth(candidate, isSectionHeading),
      maxWidth,
    );
    wrapped.forEach((lineText, idx) => {
      output.push({
        text: lineText,
        isTableRow,
        isSectionHeading: idx === 0 && isSectionHeading,
      });
    });
  }
  return output;
}

function computeTableColumnWidths(
  rows: readonly (readonly string[])[],
  colCount: number,
  totalWidth: number,
  measureWidth: (text: string, bold: boolean) => number,
  cellPadX: number,
): number[] {
  const minColWidth = Math.min(44, totalWidth / colCount);
  const maxColWidth = Math.max(minColWidth * 1.4, totalWidth * 0.2);
  const rawWeights: number[] = [];

  for (let col = 0; col < colCount; col += 1) {
    let preferred = minColWidth;
    for (let r = 0; r < rows.length; r += 1) {
      const cell = rows[r]?.[col] ?? '';
      if (!cell) continue;
      const w = measureWidth(cell, r === 0) + cellPadX * 2 + 4;
      const bounded = Math.min(maxColWidth, Math.max(minColWidth, w));
      if (bounded > preferred) preferred = bounded;
    }
    rawWeights.push(preferred);
  }

  const sumWeights = rawWeights.reduce((acc, w) => acc + w, 0) || totalWidth;
  const scaled = rawWeights.map((w) => Math.max(minColWidth, (w / sumWeights) * totalWidth));
  const scaledSum = scaled.reduce((acc, w) => acc + w, 0);
  if (scaledSum > 0) {
    const ratio = totalWidth / scaledSum;
    return scaled.map((w) => w * ratio);
  }
  return Array<number>(colCount).fill(totalWidth / colCount);
}

function isNumericCellValue(value: string): boolean {
  return /^-?\d+(?:[.,]\d+)*%?$/u.test(value.trim());
}

function fitHeaderTitle(
  prefix: string,
  rawTitle: string,
  measureWidth: (candidate: string) => number,
  maxWidth: number,
): string {
  const full = `${prefix}${rawTitle}`;
  if (measureWidth(full) <= maxWidth) return full;
  let lo = 0;
  let hi = rawTitle.length;
  let best = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const candidate = `${prefix}${rawTitle.slice(0, mid)}...`;
    if (measureWidth(candidate) <= maxWidth) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return `${prefix}${rawTitle.slice(0, best)}...`;
}

/**
 * Thuật toán: Phân trang văn bản, trang chiếu (`\f`) và bảng biểu lưới nhiều cột (tự động khổ ngang A4 khi `>= 6` cột)
 * lên PDF nhúng phông Unicode `Noto Sans` (lùi an toàn về `Helvetica` + `toWinAnsiSafeText`),
 * ngắt trang riêng theo từng slide, căn thẳng hàng các ô kể cả ô trống và đặt số trang căn giữa tránh chồng mã QR.
 */
export async function renderSanitizedTextToPdf(
  title: string,
  content: string,
  maxPages: number = 50,
): Promise<Buffer> {
  const pdfDoc = await PDFDocument.create();
  const {
    font,
    fontBold: boldFont,
    isUnicode,
    supportedCodePoints,
  } = await embedUnicodePdfFonts(pdfDoc);
  const normalizeText = isUnicode
    ? (input: string) => sanitizeUnicodePdfText(input, supportedCodePoints)
    : toWinAnsiSafeText;
  const measureLineWidth = (text: string, isSectionHeading: boolean): number =>
    (isSectionHeading ? boldFont : font).widthOfTextAtSize(text, isSectionHeading ? 11 : 9.5);

  const safeTitle = normalizeText(title);
  const titleFontSize = safeTitle.length > 44 ? 11 : 14;
  const safeMaxPages = Math.max(1, Math.min(Math.trunc(maxPages) || 50, MAX_FALLBACK_PDF_PAGES));

  const sections = content
    .split('\f')
    .map((section) => parseSectionBlocks(section, normalizeText))
    .filter((blocks) => blocks.length > 0);

  let pageCount = 0;

  for (const blocks of sections) {
    if (pageCount >= safeMaxPages) break;

    const maxCols = blocks.reduce(
      (max, block) => (block.kind === 'table' ? Math.max(max, block.colCount) : max),
      0,
    );
    const useLandscape = maxCols >= 6;
    const pageWidth = useLandscape ? LANDSCAPE_PAGE_WIDTH : PORTRAIT_PAGE_WIDTH;
    const pageHeight = useLandscape ? LANDSCAPE_PAGE_HEIGHT : PORTRAIT_PAGE_HEIGHT;
    const marginX = useLandscape ? LANDSCAPE_MARGIN_X : PORTRAIT_MARGIN_X;
    const usableWidth = pageWidth - marginX * 2;

    let currentPage: PDFPage | null = null;
    let yPos = 0;
    let itemsOnPage = 0;

    const startPage = (): PDFPage | null => {
      if (pageCount >= safeMaxPages) return null;
      const nextPage = pdfDoc.addPage([pageWidth, pageHeight]);
      pageCount += 1;
      itemsOnPage = 0;

      if (pageCount === 1) {
        const headerText = fitHeaderTitle(
          'Converted Document: ',
          safeTitle,
          (candidate) => boldFont.widthOfTextAtSize(candidate, titleFontSize),
          usableWidth,
        );
        nextPage.drawText(headerText, {
          x: marginX,
          y: pageHeight - 38,
          size: titleFontSize,
          font: boldFont,
          color: rgb(0.1, 0.1, 0.1),
        });
        nextPage.drawText('Sanitized Structured Office Preview (Macros/Scripts Blocked)', {
          x: marginX,
          y: pageHeight - 54,
          size: 9,
          font,
          color: rgb(0.4, 0.4, 0.4),
        });
        yPos = pageHeight - 76;
      } else {
        yPos = pageHeight - 42;
      }
      return nextPage;
    };

    currentPage = startPage();
    if (!currentPage) break;

    for (const block of blocks) {
      if (block.kind === 'text') {
        const wrappedLines = wrapContentLines(block.lines, measureLineWidth, usableWidth);
        for (const entry of wrappedLines) {
          const lineStep = entry.isSectionHeading ? 20 : 17;
          if (itemsOnPage > 0 && yPos - lineStep < FALLBACK_MIN_CONTENT_Y) {
            currentPage = startPage();
            if (!currentPage) break;
          }
          if (!currentPage) break;
          if (entry.isTableRow) {
            currentPage.drawRectangle({
              x: marginX - 4,
              y: yPos - 4,
              width: usableWidth + 8,
              height: 16,
              color: itemsOnPage % 2 === 0 ? rgb(0.96, 0.97, 0.98) : rgb(1, 1, 1),
              borderColor: rgb(0.84, 0.86, 0.89),
              borderWidth: 0.5,
            });
          }
          currentPage.drawText(entry.text, {
            x: marginX,
            y: yPos,
            size: entry.isSectionHeading ? 11 : 9.5,
            font: entry.isSectionHeading ? boldFont : font,
            color: entry.isSectionHeading ? rgb(0.08, 0.08, 0.08) : rgb(0.14, 0.14, 0.14),
          });
          yPos -= lineStep;
          itemsOnPage += 1;
        }
        continue;
      }

      const tableFontSize = block.colCount >= 8 ? 7.5 : block.colCount >= 6 ? 8 : 8.5;
      const cellLineHeight = tableFontSize + 3;
      const cellPadX = block.colCount >= 8 ? 3 : 4;
      const cellPadY = 4;
      const colWidths = computeTableColumnWidths(
        block.rows,
        block.colCount,
        usableWidth,
        (text, bold) => (bold ? boldFont : font).widthOfTextAtSize(text, tableFontSize),
        cellPadX,
      );

      const layoutTableRow = (row: readonly string[], isBoldRow: boolean) => {
        const activeFont = isBoldRow ? boldFont : font;
        const wrappedCells = row.map((cellText, colIdx) => {
          const colW = colWidths[colIdx] ?? usableWidth / block.colCount;
          const maxCellTextW = Math.max(12, colW - cellPadX * 2);
          return wrapTextToWidth(
            cellText,
            (candidate) => activeFont.widthOfTextAtSize(candidate, tableFontSize),
            maxCellTextW,
          );
        });
        const maxLines = Math.max(1, ...wrappedCells.map((c) => c.length));
        const height = Math.max(16, maxLines * cellLineHeight + cellPadY * 2);
        return { wrappedCells, height, activeFont };
      };

      const drawTableRow = (
        page: PDFPage,
        row: readonly string[],
        layout: ReturnType<typeof layoutTableRow>,
        style: 'header' | 'summary' | 'even' | 'odd',
      ): void => {
        const rowBottomY = yPos - layout.height;
        const fillColor =
          style === 'header'
            ? rgb(0.9, 0.93, 0.97)
            : style === 'summary'
              ? rgb(0.94, 0.96, 0.99)
              : style === 'even'
                ? rgb(0.985, 0.99, 0.995)
                : rgb(1, 1, 1);

        let colX = marginX;
        for (let colIdx = 0; colIdx < block.colCount; colIdx += 1) {
          const colW = colWidths[colIdx] ?? usableWidth / block.colCount;
          page.drawRectangle({
            x: colX,
            y: rowBottomY,
            width: colW,
            height: layout.height,
            color: fillColor,
            borderColor: rgb(0.76, 0.8, 0.85),
            borderWidth: 0.5,
          });
          const lines = layout.wrappedCells[colIdx] ?? [''];
          const rawCell = row[colIdx] ?? '';
          const alignRight =
            style !== 'header' && rawCell.length > 0 && isNumericCellValue(rawCell);
          lines.forEach((lineText, lineIndex) => {
            if (!lineText) return;
            const textW = layout.activeFont.widthOfTextAtSize(lineText, tableFontSize);
            const drawX = alignRight
              ? Math.max(colX + cellPadX, colX + colW - cellPadX - textW)
              : colX + cellPadX;
            const drawY = yPos - cellPadY - tableFontSize - lineIndex * cellLineHeight;
            page.drawText(lineText, {
              x: drawX,
              y: drawY,
              size: tableFontSize,
              font: layout.activeFont,
              color: style === 'header' ? rgb(0.08, 0.12, 0.18) : rgb(0.14, 0.14, 0.14),
            });
          });
          colX += colW;
        }
        yPos = rowBottomY;
        itemsOnPage += 1;
      };

      const hasHeaderRow = block.rows.length > 1;
      const headerRow = hasHeaderRow ? block.rows[0] : undefined;
      const headerLayout = headerRow ? layoutTableRow(headerRow, true) : undefined;

      for (let rIdx = 0; rIdx < block.rows.length; rIdx += 1) {
        const row = block.rows[rIdx];
        if (!row) continue;
        const isHeader = rIdx === 0 && hasHeaderRow;
        const isSummary =
          !isHeader &&
          rIdx === block.rows.length - 1 &&
          block.rows.length > 2 &&
          /^(?:SUM|TỔNG|TONG|TOTAL)\b/iu.test((row[0] ?? '') || (row[1] ?? ''));
        const layout = isHeader && headerLayout ? headerLayout : layoutTableRow(row, isSummary);

        if (itemsOnPage > 0 && yPos - layout.height < FALLBACK_MIN_CONTENT_Y) {
          currentPage = startPage();
          if (!currentPage) break;
          if (!isHeader && headerRow && headerLayout) {
            drawTableRow(currentPage, headerRow, headerLayout, 'header');
          }
        }
        if (!currentPage) break;

        const style = isHeader ? 'header' : isSummary ? 'summary' : rIdx % 2 === 0 ? 'even' : 'odd';
        drawTableRow(currentPage, row, layout, style);
      }
      yPos -= 8;
    }
  }

  if (pageCount === 0) {
    const page = pdfDoc.addPage([PORTRAIT_PAGE_WIDTH, PORTRAIT_PAGE_HEIGHT]);
    const headerText = fitHeaderTitle(
      'Converted Document: ',
      safeTitle,
      (candidate) => boldFont.widthOfTextAtSize(candidate, titleFontSize),
      PORTRAIT_PAGE_WIDTH - PORTRAIT_MARGIN_X * 2,
    );
    page.drawText(headerText, {
      x: PORTRAIT_MARGIN_X,
      y: 800,
      size: titleFontSize,
      font: boldFont,
    });
    page.drawText('(Document has no printable text content)', {
      x: PORTRAIT_MARGIN_X,
      y: 770,
      size: 10,
      font,
    });
  }

  const allPages = pdfDoc.getPages();
  const totalPages = allPages.length;
  allPages.forEach((page, idx) => {
    const { width } = page.getSize();
    const pageLabel = `Page ${idx + 1} / ${totalPages}`;
    const labelWidth = font.widthOfTextAtSize(pageLabel, 8);
    page.drawText(pageLabel, {
      x: Math.max(PORTRAIT_MARGIN_X, (width - labelWidth) / 2),
      y: 20,
      size: 8,
      font,
      color: rgb(0.45, 0.45, 0.45),
    });
  });

  return Buffer.from(await pdfDoc.save());
}

/**
 * Thuật toán: Chuyển tự ký hiệu typo/toán học/tiền tệ Unicode và gấp dấu tiếng Việt NFD sang ASCII thuần (`0x20..0x7E`)
 * tương thích tuyệt đối với WinAnsi `StandardFonts.Helvetica` trong `pdf-lib` mà không sinh ký tự `?` cho dấu đầu dòng/gạch ngang.
 */
export function toWinAnsiSafeText(input: string): string {
  return input
    .replace(/[\u200B-\u200D\uFEFF]/gu, '')
    .replace(/[\u00B7\u2022\u2023\u2043\u2219\u25AA\u25AB\u25CF\u25CB\u25E6\u30FB]/gu, '-')
    .replace(/[\u2010-\u2015\u2212]/gu, '-')
    .replace(/[\u2018\u2019\u201A\u201B]/gu, "'")
    .replace(/[\u201C\u201D\u201E\u201F\u00AB\u00BB]/gu, '"')
    .replace(/\u2026/gu, '...')
    .replace(/\u20AB/gu, 'VND')
    .replace(/\u20AC/gu, 'EUR')
    .replace(/\u00B0/gu, ' deg')
    .replace(/\u00D7/gu, 'x')
    .replace(/\u00F7/gu, '/')
    .replace(/\u00B1/gu, '+/-')
    .replace(/\u2264/gu, '<=')
    .replace(/\u2265/gu, '>=')
    .replace(/\u2260/gu, '!=')
    .replace(/\u2248/gu, '~')
    .replace(/\u2192/gu, '->')
    .replace(/\u2190/gu, '<-')
    .replace(/\u2194/gu, '<->')
    .replace(/[\u2713\u2714]/gu, '[v]')
    .replace(/[\u2717\u2718]/gu, '[x]')
    .replace(/[\u00A0\u202F\u2009\t\r\n]+/gu, ' ')
    .replace(/Đ/gu, 'D')
    .replace(/đ/gu, 'd')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/gu, '')
    .replace(/[^\x20-\x7E]/gu, '?');
}
