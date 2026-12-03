/**
 * @module OfficeOoxmlExtractorHelper
 * Thuật toán: Trích xuất cấu trúc tài liệu Office OpenXML (`.docx`, `.xlsx`, `.pptx`) an toàn không rò handle `yauzl` (`BUG-059`):
 *   1. Lắng nghe cả sự kiện `'close'` kèm cờ `entryAdvanced` để khi `readStream.destroy()` trên mục XML `> 5 MiB` vẫn gọi `zipfile.readEntry()` và `zipfile.close()` tức thì (không treo 10s).
 *   2. Giải mã thực thể XML một lượt (`decodeXmlEntities`) hỗ trợ đầy đủ thực thể tên, thập phân (`&#NNN;`) và thập lục phân (`&#xHHH;`) có chặn codepoint không hợp lệ và chống giải mã kép.
 *   3. `.xlsx`: Đọc `xl/sharedStrings.xml` kết hợp toàn bộ `xl/worksheets/sheet*.xml`, hỗ trợ ô rỗng tự đóng `<c .../>` và căn cột theo tọa độ `r="A1.."` có chốt chặn số cột/hàng chống DoS bộ nhớ.
 *   4. `.pptx`: Trích xuất toàn bộ trang chiếu `ppt/slides/slide*.xml` (không cắt 20 slide).
 */
import yauzl from 'yauzl';

const MAX_EXTRACT_BYTES = 5 * 1024 * 1024;
const MAX_XLSX_COLUMNS = 128;
const MAX_XLSX_ROWS = 2_000;
const MAX_PPTX_SLIDES = 200;
const MAX_PPTX_BLOCKS_PER_SLIDE = 500;

const NAMED_XML_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
};

function isValidXmlCodePoint(codePoint: number): boolean {
  if (!Number.isInteger(codePoint)) return false;
  if (codePoint === 0x09 || codePoint === 0x0a || codePoint === 0x0d) return true;
  if (codePoint >= 0x20 && codePoint <= 0x7e) return true;
  if (codePoint >= 0xa0 && codePoint <= 0xd7ff) return true;
  if (codePoint >= 0xe000 && codePoint <= 0xfffd) return true;
  if (codePoint >= 0x10000 && codePoint <= 0x10ffff) return true;
  return false;
}

/**
 * Thuật toán: Giải mã thực thể XML một lượt an toàn (`Single-Pass Safe XML Entity Decoder`),
 * ngăn chặn giải mã kép (`&amp;#227;` giữ nguyên `&#227;`) và loại bỏ codepoint điều khiển/surrogate/vượt chuẩn `0x10FFFF`.
 */
export function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/<[^>]+>/gu, '')
    .replace(
      /&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|(amp|lt|gt|quot|apos));/gu,
      (
        match,
        decStr: string | undefined,
        hexStr: string | undefined,
        named: string | undefined,
      ) => {
        if (named !== undefined) {
          return NAMED_XML_ENTITIES[named] ?? match;
        }
        if (decStr !== undefined) {
          const normalized = decStr.replace(/^0+/u, '') || '0';
          if (normalized.length > 7) return '';
          const codePoint = Number.parseInt(normalized, 10);
          return isValidXmlCodePoint(codePoint) ? String.fromCodePoint(codePoint) : '';
        }
        if (hexStr !== undefined) {
          const normalized = hexStr.replace(/^0+/u, '') || '0';
          if (normalized.length > 6) return '';
          const codePoint = Number.parseInt(normalized, 16);
          return isValidXmlCodePoint(codePoint) ? String.fromCodePoint(codePoint) : '';
        }
        return match;
      },
    )
    .replace(/\s+/gu, ' ')
    .trim();
}

/**
 * Thuật toán: Chuyển đổi tọa độ ô OOXML (`A1`, `E7`, `AA10`, ..., `XFD1`) sang chỉ số cột 0-based (`0..16383`) có kiểm soát biên.
 */
export function parseXlsxColumnIndex(cellRef: string): number | null {
  const match = /^([A-Za-z]{1,3})[1-9]\d*$/u.exec(cellRef.trim());
  if (!match?.[1]) return null;
  const letters = match[1].toUpperCase();
  let colNumber = 0;
  for (let i = 0; i < letters.length; i += 1) {
    colNumber = colNumber * 26 + (letters.charCodeAt(i) - 64);
  }
  const zeroBased = colNumber - 1;
  if (zeroBased < 0 || zeroBased > 16_383) return null;
  return zeroBased;
}

function extractEntriesMap(
  buffer: Buffer,
  matcher: (fileName: string) => boolean,
): Promise<Map<string, string>> {
  return new Promise((resolve) => {
    const results = new Map<string, string>();
    yauzl.fromBuffer(buffer, { lazyEntries: true, autoClose: false }, (err, zipfile) => {
      if (err || !zipfile) return resolve(results);
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        try {
          zipfile.close();
        } catch {
          // Bỏ qua lỗi đóng luồng
        }
        resolve(results);
      };

      zipfile.readEntry();
      zipfile.on('entry', (entry) => {
        if (settled) return;
        if (!matcher(entry.fileName)) {
          zipfile.readEntry();
          return;
        }
        zipfile.openReadStream(entry, (streamErr, readStream) => {
          if (streamErr || !readStream) {
            zipfile.readEntry();
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          let entryAdvanced = false;
          const advanceEntry = (): void => {
            if (entryAdvanced || settled) return;
            entryAdvanced = true;
            zipfile.readEntry();
          };

          readStream.on('data', (c: Buffer) => {
            total += c.length;
            if (total <= MAX_EXTRACT_BYTES) {
              chunks.push(c);
            } else {
              readStream.destroy();
            }
          });
          readStream.on('end', () => {
            if (total <= MAX_EXTRACT_BYTES) {
              results.set(entry.fileName, Buffer.concat(chunks).toString('utf8'));
            }
            advanceEntry();
          });
          readStream.on('close', advanceEntry);
          readStream.on('error', advanceEntry);
        });
      });
      zipfile.on('end', finish);
      zipfile.on('error', finish);
    });
  });
}

function parseDocxStructuredText(xml: string): string {
  const blocks: string[] = [];
  const tokenRe = /<w:tbl\b[\s\S]*?<\/w:tbl>|<w:p\b[\s\S]*?<\/w:p>/gu;
  for (const match of xml.matchAll(tokenRe)) {
    const token = match[0];
    if (token.startsWith('<w:tbl')) {
      const rows = token.match(/<w:tr\b[\s\S]*?<\/w:tr>/gu) ?? [];
      for (const rowXml of rows) {
        const cells = (rowXml.match(/<w:tc\b[\s\S]*?<\/w:tc>/gu) ?? []).map((cellXml) =>
          decodeXmlEntities(cellXml.replace(/<\/w:p>/gu, ' ')),
        );
        if (cells.some((c) => c.length > 0)) {
          blocks.push(`| ${cells.join(' | ')} |`);
        }
      }
    } else {
      const line = decodeXmlEntities(token.replace(/<\/w:r>/gu, ' '));
      if (line.length > 0) blocks.push(line);
    }
  }
  return blocks.join('\n');
}

function extractWorksheetCellValue(
  attrs: string,
  inner: string | undefined,
  sharedStrings: readonly string[],
): string {
  if (inner === undefined || inner.length === 0) {
    return '';
  }
  const typeMatch = /\bt=(?:"([^"]+)"|'([^']+)')/u.exec(attrs);
  const typeAttr = typeMatch?.[1] ?? typeMatch?.[2] ?? '';
  if (typeAttr === 'inlineStr') {
    return decodeXmlEntities(inner);
  }
  const rawVal = /<v\b[^>]*>([\s\S]*?)<\/v>/u.exec(inner)?.[1] ?? '';
  const cleanVal = decodeXmlEntities(rawVal);
  if (typeAttr === 's') {
    const idx = Number.parseInt(cleanVal, 10);
    if (Number.isInteger(idx) && idx >= 0 && idx < sharedStrings.length) {
      return sharedStrings[idx] ?? '';
    }
    return cleanVal;
  }
  return cleanVal;
}

function parseWorksheetRows(sharedStrings: readonly string[], sheetXml: string): string[] {
  const lines: string[] = [];
  for (const rowMatch of sheetXml.matchAll(/<row\b[^>]*?(?:\/>|>([\s\S]*?)<\/row>)/gu)) {
    if (lines.length >= MAX_XLSX_ROWS) break;
    const rowInner = rowMatch[1];
    if (!rowInner) continue;

    const rowCells = new Map<number, string>();
    let nextColIndex = 0;
    let maxNonEmptyCol = -1;

    for (const cellMatch of rowInner.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/gu)) {
      const attrs = cellMatch[1] ?? '';
      const inner = cellMatch[2];
      const refMatch = /\br=(?:"([^"]+)"|'([^']+)')/u.exec(attrs);
      const cellRef = refMatch?.[1] ?? refMatch?.[2];
      let colIndex: number;

      if (cellRef !== undefined) {
        const parsedCol = parseXlsxColumnIndex(cellRef);
        if (parsedCol === null) continue;
        colIndex = parsedCol;
        nextColIndex = colIndex + 1;
      } else {
        colIndex = nextColIndex;
        nextColIndex += 1;
      }

      if (colIndex < 0 || colIndex >= MAX_XLSX_COLUMNS) continue;

      const cellValue = extractWorksheetCellValue(attrs, inner, sharedStrings);
      rowCells.set(colIndex, cellValue);
      if (cellValue.length > 0 && colIndex > maxNonEmptyCol) {
        maxNonEmptyCol = colIndex;
      }
    }

    if (maxNonEmptyCol >= 0) {
      const alignedCells: string[] = [];
      for (let col = 0; col <= maxNonEmptyCol; col += 1) {
        alignedCells.push(rowCells.get(col) ?? '');
      }
      lines.push(`| ${alignedCells.join(' | ')} |`);
    }
  }
  return lines;
}

function parseXlsxStructuredText(
  sharedXml: string | undefined,
  sheetEntries: ReadonlyArray<readonly [string, string]>,
): string {
  const sharedStrings: string[] = [];
  if (sharedXml) {
    for (const si of sharedXml.matchAll(/<si\b[\s\S]*?<\/si>/gu)) {
      sharedStrings.push(decodeXmlEntities(si[0]));
    }
  }
  if (sheetEntries.length === 0) {
    return sharedStrings.length > 0
      ? sharedStrings.join('\n')
      : 'Workbook contains no printable cells.';
  }

  const sections: string[] = [];
  sheetEntries.forEach(([, sheetXml], index) => {
    const rows = parseWorksheetRows(sharedStrings, sheetXml);
    if (rows.length > 0) {
      if (sheetEntries.length > 1) {
        sections.push(`[Sheet ${index + 1}]`);
      }
      sections.push(...rows);
    }
  });

  return sections.length > 0 ? sections.join('\n') : sharedStrings.join('\n') || 'Empty worksheet.';
}

function parsePptxSlideText(xml: string, slideNumber: number): string {
  const blocks: string[] = [];
  const tokenRe = /<a:tbl\b[\s\S]*?<\/a:tbl>|<a:p\b[^>]*?(?:\/>|>([\s\S]*?)<\/a:p>)/gu;
  for (const match of xml.matchAll(tokenRe)) {
    if (blocks.length >= MAX_PPTX_BLOCKS_PER_SLIDE) break;
    const token = match[0];
    if (token.startsWith('<a:tbl')) {
      const rows = token.match(/<a:tr\b[\s\S]*?<\/a:tr>/gu) ?? [];
      for (const rowXml of rows) {
        if (blocks.length >= MAX_PPTX_BLOCKS_PER_SLIDE) break;
        const cells = (rowXml.match(/<a:tc\b[\s\S]*?<\/a:tc>/gu) ?? []).map((cellXml) =>
          decodeXmlEntities(cellXml.replace(/<\/a:p>/gu, ' ')),
        );
        if (cells.some((c) => c.length > 0)) {
          blocks.push(`| ${cells.join(' | ')} |`);
        }
      }
    } else {
      const paragraphInner = match[1];
      if (!paragraphInner) continue;
      const buCharMatch = /<a:buChar\b[^>]*\bchar=(?:"([^"]+)"|'([^']+)')/u.exec(paragraphInner);
      const bulletPrefix = buCharMatch
        ? decodeXmlEntities(buCharMatch[1] ?? buCharMatch[2] ?? '')
        : '';
      const subParts = paragraphInner.split(/<a:br\b[^>]*?(?:\/>|>[\s\S]*?<\/a:br>)/gu);
      for (let partIdx = 0; partIdx < subParts.length; partIdx += 1) {
        if (blocks.length >= MAX_PPTX_BLOCKS_PER_SLIDE) break;
        const part = subParts[partIdx] ?? '';
        const line = decodeXmlEntities(part);
        if (line.length > 0) {
          const prefixed =
            partIdx === 0 &&
            bulletPrefix.length > 0 &&
            !line.startsWith(bulletPrefix) &&
            !/^[-•*]\s/u.test(line)
              ? `${bulletPrefix} ${line}`
              : line;
          blocks.push(prefixed);
        }
      }
    }
  }
  if (blocks.length === 0) {
    return `[Slide ${slideNumber}]`;
  }
  return `[Slide ${slideNumber}]\n${blocks.join('\n')}`;
}

/**
 * Thuật toán: Trích xuất văn bản có cấu trúc bảng biểu từ gói nén Office OpenXML đã qua kiểm định an ninh.
 */
export async function extractOfficeFallbackText(
  officeBuffer: Buffer,
  filename: string,
): Promise<string> {
  const ext = filename.split('.').pop()?.toLowerCase();
  if (ext === 'docx') {
    const entries = await extractEntriesMap(officeBuffer, (f) => f === 'word/document.xml');
    const xml = entries.get('word/document.xml');
    return xml
      ? parseDocxStructuredText(xml) || 'Document body is empty.'
      : 'Document body is empty.';
  }
  if (ext === 'xlsx') {
    const entries = await extractEntriesMap(
      officeBuffer,
      (f) => f === 'xl/sharedStrings.xml' || /^xl\/worksheets\/sheet\d+\.xml$/u.test(f),
    );
    const sortedSheets = [...entries.entries()]
      .filter(([name]) => /^xl\/worksheets\/sheet\d+\.xml$/u.test(name))
      .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }));
    return parseXlsxStructuredText(entries.get('xl/sharedStrings.xml'), sortedSheets);
  }
  if (ext === 'pptx') {
    const entries = await extractEntriesMap(officeBuffer, (f) =>
      /^ppt\/slides\/slide\d+\.xml$/u.test(f),
    );
    const sortedSlides = [...entries.entries()]
      .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }))
      .slice(0, MAX_PPTX_SLIDES);
    const slidesText = sortedSlides.map(([, xml], idx) => parsePptxSlideText(xml, idx + 1));
    return slidesText.length > 0 ? slidesText.join('\f') : 'Presentation slide content.';
  }
  return `Document: ${filename}\nFormat: Office OpenXML`;
}
