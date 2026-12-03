/**
 * Module: Unicode PDF Font Loader (`Noto Sans` Regular/Bold + `@pdf-lib/fontkit`, BUG-12)
 * Thuật toán: Nạp một lần và lưu đệm bộ phông TrueType `NotoSans-Regular.ttf` / `NotoSans-Bold.ttf` đóng gói tại
 * `@sda/contracts/assets/fonts` để kết xuất PDF tiếng Việt có dấu sắc nét (đầy đủ `ă â đ ê ô ơ ư ₫ — •`) bằng
 * `pdf-lib` + `@pdf-lib/fontkit` với `{ subset: true }` giúp giữ dung lượng tệp nhỏ gọn.
 */
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import fontkit from '@pdf-lib/fontkit';
import { StandardFonts, type PDFDocument, type PDFFont } from 'pdf-lib';
import { resolveMonorepoPath } from './workspace-path.helper.js';

interface CachedFontBytes {
  regular: Uint8Array;
  bold: Uint8Array;
}

let cachedFonts: CachedFontBytes | null | undefined;

function resolveContractsFontsDir(): string | null {
  const candidates: string[] = [];
  try {
    const req = createRequire(import.meta.url);
    const contractsPkgPath = req.resolve('@sda/contracts/package.json');
    candidates.push(path.join(path.dirname(contractsPkgPath), 'assets', 'fonts'));
  } catch {
    // Fallback to monorepo root resolution below.
  }
  candidates.push(
    resolveMonorepoPath(
      undefined,
      'packages/contracts/assets/fonts',
      import.meta.dirname,
      '../../..',
    ),
  );

  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, 'NotoSans-Regular.ttf')) &&
      fs.existsSync(path.join(dir, 'NotoSans-Bold.ttf'))
    ) {
      return dir;
    }
  }
  return null;
}

function loadUnicodeFontBytes(): CachedFontBytes | null {
  if (cachedFonts !== undefined) return cachedFonts;
  const dir = resolveContractsFontsDir();
  if (!dir) {
    cachedFonts = null;
    return null;
  }
  try {
    cachedFonts = {
      regular: fs.readFileSync(path.join(dir, 'NotoSans-Regular.ttf')),
      bold: fs.readFileSync(path.join(dir, 'NotoSans-Bold.ttf')),
    };
    return cachedFonts;
  } catch {
    cachedFonts = null;
    return null;
  }
}

export interface EmbeddedPdfFonts {
  font: PDFFont;
  fontBold: PDFFont;
  isUnicode: boolean;
  supportedCodePoints: ReadonlySet<number> | null;
}

/**
 * Thuật toán: Nhúng cặp phông chữ Unicode `Noto Sans` (Regular/Bold, subset) vào tài liệu `PDFDocument`.
 * Tự động lùi về `StandardFonts.Helvetica` nếu môi trường không có tệp phông `.ttf` để không bao giờ sập tiến trình.
 */
export async function embedUnicodePdfFonts(pdfDoc: PDFDocument): Promise<EmbeddedPdfFonts> {
  const fontBytes = loadUnicodeFontBytes();
  if (fontBytes) {
    try {
      pdfDoc.registerFontkit(fontkit);
      const [font, fontBold] = await Promise.all([
        pdfDoc.embedFont(fontBytes.regular, { subset: true }),
        pdfDoc.embedFont(fontBytes.bold, { subset: true }),
      ]);
      const regularSet = new Set<number>(font.getCharacterSet());
      const boldSet = new Set<number>(fontBold.getCharacterSet());
      const intersection = new Set<number>();
      for (const cp of regularSet) {
        if (boldSet.has(cp)) intersection.add(cp);
      }
      return { font, fontBold, isUnicode: true, supportedCodePoints: intersection };
    } catch {
      // Fall through to StandardFonts fallback below.
    }
  }

  const [font, fontBold] = await Promise.all([
    pdfDoc.embedFont(StandardFonts.Helvetica),
    pdfDoc.embedFont(StandardFonts.HelveticaBold),
  ]);
  return { font, fontBold, isUnicode: false, supportedCodePoints: null };
}

const UNICODE_GLYPH_FALLBACKS: Readonly<Record<string, string>> = {
  '\u00B7': '-',
  '\u2022': '-',
  '\u2023': '-',
  '\u2043': '-',
  '\u2219': '-',
  '\u25AA': '-',
  '\u25AB': '-',
  '\u25CF': '-',
  '\u25CB': '-',
  '\u25E6': '-',
  '\u30FB': '-',
  '\u2010': '-',
  '\u2011': '-',
  '\u2012': '-',
  '\u2013': '-',
  '\u2014': '-',
  '\u2015': '-',
  '\u2212': '-',
  '\u2018': "'",
  '\u2019': "'",
  '\u201A': "'",
  '\u201B': "'",
  '\u201C': '"',
  '\u201D': '"',
  '\u201E': '"',
  '\u201F': '"',
  '\u00AB': '"',
  '\u00BB': '"',
  '\u2026': '...',
  '\u20AB': 'VND',
  '\u20AC': 'EUR',
  '\u00B0': ' deg',
  '\u00D7': 'x',
  '\u00F7': '/',
  '\u00B1': '+/-',
  '\u2264': '<=',
  '\u2265': '>=',
  '\u2260': '!=',
  '\u2248': '~',
  '\u2192': '->',
  '\u2190': '<-',
  '\u2194': '<->',
  '\u2713': '[v]',
  '\u2714': '[v]',
  '\u2717': '[x]',
  '\u2718': '[x]',
};

/**
 * Thuật toán: Làm sạch chuỗi Unicode cho PDF có phông TrueType nhúng (`sanitizeUnicodePdfText`)
 * Mục đích: Giữ nguyên 100% dấu tiếng Việt NFC (`ă â đ ê ô ơ ư ế ệ ợ ữ ỹ`), gạch ngang (`—`), dấu đầu dòng (`•`),
 * ký hiệu tiền tệ (`₫`), đồng thời loại bỏ ký tự điều khiển và chuyển tự an toàn ký hiệu ngoài bảng glyph trước khi lùi về `?`.
 */
export function sanitizeUnicodePdfText(
  input: string,
  supportedCodePoints?: ReadonlySet<number> | null,
): string {
  if (!input) return '';
  const normalized = input
    .normalize('NFC')
    .replace(/[\u200B-\u200D\uFEFF]/gu, '')
    .replace(/[\u00A0\u202F\u2009\r\n\t]+/gu, ' ')
    .replace(/\p{Cc}/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();

  if (!supportedCodePoints) {
    return normalized;
  }

  let safe = '';
  for (const ch of normalized) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && supportedCodePoints.has(cp)) {
      safe += ch;
    } else {
      const mapped = UNICODE_GLYPH_FALLBACKS[ch];
      safe += mapped !== undefined ? mapped : '?';
    }
  }
  return safe;
}
