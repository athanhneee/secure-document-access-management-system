import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { BadRequestException } from '@nestjs/common';
import { AppErrorCode } from '@sda/contracts';
import { EnvSchema } from '../dist/config/env.schema.js';
import { FileValidationService } from '../dist/modules/documents/file-validation.service.js';
import { ZipBombGuardService } from '../dist/modules/documents/zip-bomb-guard.service.js';
import {
  MIN_RATIO_CHECK_UNCOMPRESSED_BYTES,
  inflateAndInspectZipEntry,
} from '../dist/modules/documents/zip-entry-inflation.helper.js';
import { AntivirusScannerService } from '../dist/modules/documents/antivirus-scanner.service.js';
import {
  createZipBuffer,
  createSamplePdfBuffer,
  createSampleDocxBuffer,
  createSampleXlsxBuffer,
} from './helpers/zip-builder.mjs';
import { createMockConfig } from './helpers/document-ingestion-mocks.mjs';

test('FileValidationService: sanitizes filename, strips path traversal, null bytes, and Unicode spoofing', () => {
  const validator = new FileValidationService();

  assert.equal(validator.sanitizeFilename('annual_report_2026.pdf'), 'annual_report_2026.pdf');
  assert.equal(validator.sanitizeFilename('../../etc/passwd.pdf'), 'passwd.pdf');
  assert.equal(validator.sanitizeFilename('..\\..\\Windows\\System32\\secret.docx'), 'secret.docx');

  assert.throws(() => validator.sanitizeFilename('evil.pdf\0.docx'), /null byte/i);
  assert.throws(() => validator.sanitizeFilename('test\u0000.pdf'), /null byte/i);
  assert.throws(() => validator.sanitizeFilename('test\u202Efdp.exe'), /bidirectional override/i);

  const sanitized = validator.sanitizeFilename('report\u200B\uFEFF_q3.pdf');
  assert.equal(sanitized, 'report_q3.pdf');

  assert.throws(
    () => validator.sanitizeFilename('memo.exe.pdf'),
    /forbidden executable double extension/i,
  );
  assert.throws(
    () => validator.sanitizeFilename('script.sh.docx'),
    /forbidden executable double extension/i,
  );
  assert.throws(
    () => validator.sanitizeFilename('payload.php.xlsx'),
    /forbidden executable double extension/i,
  );
});

test('FileValidationService: strictly validates allowed extensions and declared MIME types', () => {
  const validator = new FileValidationService();

  assert.doesNotThrow(() => validator.validateExtensionAndMime('doc.pdf', 'application/pdf'));
  assert.doesNotThrow(() =>
    validator.validateExtensionAndMime(
      'doc.docx',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    ),
  );
  assert.doesNotThrow(() =>
    validator.validateExtensionAndMime(
      'sheet.xlsx',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ),
  );
  assert.doesNotThrow(() =>
    validator.validateExtensionAndMime(
      'pres.pptx',
      'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    ),
  );

  assert.throws(
    () => validator.validateExtensionAndMime('doc.doc', 'application/msword'),
    /unsupported file extension/i,
  );
  assert.throws(
    () => validator.validateExtensionAndMime('file.exe', 'application/x-msdownload'),
    /unsupported file extension/i,
  );
  assert.throws(
    () => validator.validateExtensionAndMime('image.png', 'image/png'),
    /unsupported file extension/i,
  );

  assert.throws(
    () => validator.validateExtensionAndMime('evil.pdf', 'text/html'),
    /MIME type 'text\/html' does not match expected/i,
  );
  assert.throws(
    () => validator.validateExtensionAndMime('fake.docx', 'application/octet-stream'),
    /does not match expected MIME/i,
  );
});

test('FileValidationService: rejects files when magic bytes do not match declared format', () => {
  const validator = new FileValidationService();

  const validPdf = Buffer.from('%PDF-1.4 sample');
  assert.doesNotThrow(() => validator.validateMagicBytes(validPdf, '.pdf'));

  const fakePdf = Buffer.from('<html><body>Not a PDF</body></html>');
  assert.throws(() => validator.validateMagicBytes(fakePdf, '.pdf'), /magic bytes/i);

  const validZipHeader = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
  assert.doesNotThrow(() => validator.validateMagicBytes(validZipHeader, '.docx'));

  const fakeDocx = Buffer.from('MZ\x90\x00 This is an EXE');
  assert.throws(
    () => validator.validateMagicBytes(fakeDocx, '.docx'),
    /Office OpenXML zip magic bytes/i,
  );
});

test('ZipBombGuardService: accepts valid Office OpenXML package and rejects invalid zip or zip bombs', async () => {
  const config = createMockConfig({
    ZIP_MAX_ENTRIES: 10,
    ZIP_MAX_TOTAL_UNCOMPRESSED_SIZE: 100_000,
    ZIP_MAX_DEPTH: 3,
    ZIP_MAX_COMPRESSION_RATIO: 10,
  });
  const guard = new ZipBombGuardService(config);

  const validDocx = createSampleDocxBuffer('Executive briefing');
  await assert.doesNotReject(async () => {
    await guard.inspectOfficeZip(validDocx, '.docx');
  });

  const validXlsx = createSampleXlsxBuffer();
  await assert.doesNotReject(async () => {
    await guard.inspectOfficeZip(validXlsx, '.xlsx');
  });

  const genericZip = createZipBuffer([
    { name: 'hello.txt', content: 'World' },
    { name: 'data.json', content: '{}' },
  ]);
  await assert.rejects(async () => {
    await guard.inspectOfficeZip(genericZip, '.docx');
  }, /missing \[Content_Types\]\.xml/i);

  const zipMissingWordDir = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    { name: 'other/file.txt', content: 'test' },
  ]);
  await assert.rejects(async () => {
    await guard.inspectOfficeZip(zipMissingWordDir, '.docx');
  }, /missing word\/ package structure/i);

  const traversalZip = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    { name: 'word/document.xml', content: '<w:document></w:document>' },
    { name: 'word/../../etc/passwd', content: 'root:x:0:0' },
  ]);
  await assert.rejects(async () => {
    await guard.inspectOfficeZip(traversalZip, '.docx');
  }, /invalid relative path|dangerous path traversal/i);

  const tooManyEntries = [];
  for (let i = 0; i < 15; i++) {
    tooManyEntries.push({ name: `word/entry${i}.xml`, content: `data ${i}` });
  }
  tooManyEntries.push({ name: '[Content_Types].xml', content: '<Types></Types>' });
  const entryBombZip = createZipBuffer(tooManyEntries);
  await assert.rejects(async () => {
    await guard.inspectOfficeZip(entryBombZip, '.docx');
  }, /too many entries/i);

  const deepZip = createZipBuffer([
    { name: '[Content_Types].xml', content: '<Types></Types>' },
    { name: 'word/sub1/sub2/sub3/sub4/deep.xml', content: 'deep' },
  ]);
  await assert.rejects(async () => {
    await guard.inspectOfficeZip(deepZip, '.docx');
  }, /directory nesting depth limit/i);
});

test('ZipBombGuardService: defaults ZIP_MAX_COMPRESSION_RATIO to 100, allows small <1 MiB OOXML style XMLs, and still blocks real/spoofed/split >1 MiB zip bombs', async () => {
  const parsedEnv = EnvSchema.parse({});
  assert.equal(parsedEnv.ZIP_MAX_COMPRESSION_RATIO, 100);
  assert.equal(MIN_RATIO_CHECK_UNCOMPRESSED_BYTES, 1_048_576);

  const envExample = await readFile(new URL('../../../.env.example', import.meta.url), 'utf8');
  assert.match(envExample, /^ZIP_MAX_COMPRESSION_RATIO=100$/mu);

  const defaultGuard = new ZipBombGuardService(createMockConfig());

  // 1. Standard Word .docx with repetitive style XMLs (~350 KB + ~438 KB < 1 MiB, ratio > 30x–100x)
  const styleBlock =
    '<w:style w:type="paragraph" w:styleId="Heading1"><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style>';
  const smallHighRatioDocx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<?xml version="1.0"?><Types></Types>' },
    {
      name: 'word/document.xml',
      content:
        '<?xml version="1.0"?><w:document><w:body><w:p>Quy dinh cong tac phi</w:p></w:body></w:document>',
    },
    {
      name: 'word/styles.xml',
      content: `<?xml version="1.0"?><w:styles>${styleBlock.repeat(3_500)}</w:styles>`,
    },
    {
      name: 'word/stylesWithEffects.xml',
      content: `<?xml version="1.0"?><w:styles>${styleBlock.repeat(4_400)}</w:styles>`,
    },
  ]);

  await assert.doesNotReject(() => defaultGuard.inspectOfficeZip(smallHighRatioDocx, '.docx'));
  // Even under a strict custom ratio (20), small < 1 MiB entries and archive total must not false-positive
  await assert.doesNotReject(() =>
    defaultGuard.inspectOfficeZip(smallHighRatioDocx, '.docx', { maxCompressionRatio: 20 }),
  );

  // 2. Large legitimate > 1 MiB XML entry with moderate ratio (< 100x) is accepted under default ratio 100
  const largeLegitimateXml = `<?xml version="1.0"?><w:document><w:body><w:p>${randomBytes(900 * 1024).toString('base64')}</w:p></w:body></w:document>`;
  const largeValidDocx = createZipBuffer([
    { name: '[Content_Types].xml', content: '<?xml version="1.0"?><Types></Types>' },
    { name: 'word/document.xml', content: largeLegitimateXml },
  ]);
  await assert.doesNotReject(() => defaultGuard.inspectOfficeZip(largeValidDocx, '.docx'));

  // 3. Real single-entry zip bomb (> 1 MiB uncompressed, > 100x compression ratio) -> blocked on declared ratio
  const singleEntryBomb = createZipBuffer([
    { name: '[Content_Types].xml', content: '<?xml version="1.0"?><Types></Types>' },
    {
      name: 'word/document.xml',
      content: `<?xml version="1.0"?><w:document>${'A'.repeat(2 * 1024 * 1024)}</w:document>`,
    },
  ]);
  await assert.rejects(
    () => defaultGuard.inspectOfficeZip(singleEntryBomb, '.docx'),
    (err) =>
      err instanceof BadRequestException &&
      err.getResponse()?.errorCode === AppErrorCode.VALIDATION_FAILED &&
      /suspicious compression ratio/iu.test(err.message),
  );

  // 4. Header-spoofed zip bomb is rejected Fail-Closed
  const spoofedRatioBomb = createZipBuffer(
    [
      { name: '[Content_Types].xml', content: '<?xml version="1.0"?><Types></Types>' },
      {
        name: 'word/document.xml',
        content: `<?xml version="1.0"?><w:document>${'A'.repeat(2 * 1024 * 1024)}</w:document>`,
      },
    ],
    { spoofUncompressedZero: true },
  );
  await assert.rejects(
    () => defaultGuard.inspectOfficeZip(spoofedRatioBomb, '.docx'),
    (err) => err instanceof BadRequestException,
  );

  // 5. Streaming helper enforces actual compression ratio only once entryActualBytes > 1 MiB
  let smallAdvanced = false;
  let smallError = null;
  await new Promise((resolve) => {
    const smallStream = Readable.from([Buffer.alloc(438_000, 0x20)]);
    inflateAndInspectZipEntry({
      zipFile: {
        openReadStream: (_entry, cb) => cb(null, smallStream),
        readEntry: () => {
          smallAdvanced = true;
          resolve();
        },
      },
      entry: { fileName: 'word/stylesWithEffects.xml', compressedSize: 13_600 },
      lowerName: 'word/styleswitheffects.xml',
      maxTotalUncompressedSize: 200 * 1024 * 1024,
      maxCompressionRatio: 20,
      addActualBytes: (delta) => delta,
      isSettled: () => false,
      finishReject: (err) => {
        smallError = err;
        resolve();
      },
    });
  });
  assert.equal(smallError, null);
  assert.equal(smallAdvanced, true);

  let streamBombError = null;
  await new Promise((resolve) => {
    let total = 0;
    let settled = false;
    const bombStream = Readable.from([Buffer.alloc(600_000, 0x41), Buffer.alloc(600_000, 0x41)]);
    inflateAndInspectZipEntry({
      zipFile: {
        openReadStream: (_entry, cb) => cb(null, bombStream),
        readEntry: () => resolve(),
      },
      entry: { fileName: 'word/document.xml', compressedSize: 2_048 },
      lowerName: 'word/document.xml',
      maxTotalUncompressedSize: 200 * 1024 * 1024,
      maxCompressionRatio: 100,
      addActualBytes: (delta) => {
        total += delta;
        return total;
      },
      isSettled: () => settled,
      finishReject: (err) => {
        settled = true;
        streamBombError = err;
        resolve();
      },
    });
  });
  assert.ok(streamBombError instanceof BadRequestException);
  assert.equal(streamBombError.getResponse()?.errorCode, AppErrorCode.VALIDATION_FAILED);
  assert.match(streamBombError.message, /actual compression ratio/iu);

  // 6. Multi-entry split-under-1MiB zip bomb (3 x 600 KiB entries = ~1.8 MiB total, > 100x total ratio)
  const splitBomb = createZipBuffer([
    { name: '[Content_Types].xml', content: '<?xml version="1.0"?><Types></Types>' },
    { name: 'word/document.xml', content: '<?xml version="1.0"?><w:document/>' },
    { name: 'word/part1.xml', content: `<p>${'B'.repeat(600 * 1024)}</p>` },
    { name: 'word/part2.xml', content: `<p>${'B'.repeat(600 * 1024)}</p>` },
    { name: 'word/part3.xml', content: `<p>${'B'.repeat(600 * 1024)}</p>` },
  ]);
  await assert.rejects(
    () => defaultGuard.inspectOfficeZip(splitBomb, '.docx'),
    (err) =>
      err instanceof BadRequestException &&
      err.getResponse()?.errorCode === AppErrorCode.VALIDATION_FAILED &&
      /total compression ratio exceeds safe limit/iu.test(err.message),
  );
});

test('AntivirusScannerService: reliably detects EICAR test string and reports INFECTED', async () => {
  const config = createMockConfig();
  const scanner = new AntivirusScannerService(config);

  const cleanPdf = createSamplePdfBuffer();
  const cleanResult = await scanner.scan(cleanPdf);
  assert.equal(cleanResult.status, 'CLEAN');

  const eicarString = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const infectedBuffer = Buffer.from(`%PDF-1.4\n${eicarString}\n%%EOF`);
  const infectedResult = await scanner.scan(infectedBuffer);

  assert.equal(infectedResult.status, 'INFECTED');
  assert.match(infectedResult.virusName ?? '', /Eicar/i);
});
