/**
 * Module: Unicode PDF Font Loader cho `@sda/worker` (`Noto Sans` Regular/Bold + `@pdf-lib/fontkit`, BUG-12)
 * Thuật toán: Nạp một lần và lưu đệm bộ phông TrueType `NotoSans-Regular.ttf` / `NotoSans-Bold.ttf` từ
 * `@sda/contracts/assets/fonts` để kết xuất báo cáo PDF tiếng Việt có dấu sắc nét với `{ subset: true }`.
 */
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import fontkit from '@pdf-lib/fontkit';
import { StandardFonts, type PDFDocument, type PDFFont } from 'pdf-lib';
import { resolveMonorepoRootFrom } from '../workspace-path.helper.js';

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
    path.join(
      resolveMonorepoRootFrom(import.meta.dirname, '../../../..'),
      'packages',
      'contracts',
      'assets',
      'fonts',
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
    } else if (ch === '\u2713' || ch === '\u2714') {
      safe += '[v]';
    } else if (ch === '\u2717' || ch === '\u2718') {
      safe += '[x]';
    } else {
      safe += '?';
    }
  }
  return safe;
}
