import type { ScanErrorCode } from './types.ts';

/** Thrown when a scan can't run: bad URL, a private address, an unreachable site, or a response that isn't a page. */
export class ScanError extends Error {
  code: ScanErrorCode;

  constructor(message: string, code: ScanErrorCode) {
    super(message);
    this.name = 'ScanError';
    this.code = code;
  }
}
