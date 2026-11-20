/**
 * Reads the start tags of an HTML document the way a browser's tokenizer does. Regexes over the raw source miscount:
 * quoted attribute values can hold ">", attributes can be unquoted or have no value, comments aren't markup, and neither
 * is the text inside <script>, <style>, <noscript>, <template>, <textarea> or <title>, where pages are full of "<script"
 * and "<img" in strings. Also tracks where <head> ends, which a page may leave out, and what sits inside an inline <svg>,
 * whose <title> is a tooltip and not the page's title.
 */
const RAW_TEXT_END = new Map(
  ['script', 'style', 'noscript', 'template', 'textarea', 'title'].map((name) => [
    name,
    new RegExp(`</${name}[\\s/>]`, 'gi'),
  ]),
);
// Any other start tag opens <body>, even without a </head> or <body> in the source.
const ALLOWED_IN_HEAD = new Set([
  'html',
  'head',
  'base',
  'basefont',
  'bgsound',
  'link',
  'meta',
  'noframes',
  'noscript',
  'script',
  'style',
  'template',
  'title',
]);
const TAG_START = /<(\/?)([a-z][^\s/>]*)/iy;
const ATTRIBUTE = /([^\s=>/][^\s=>/]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?/y;

/** Attribute values by lowercase name. A name that isn't in the tag is undefined. */
export type Attrs = Record<string, string | undefined>;

/** A start tag found in the HTML. */
export interface Tag {
  name: string;
  attrs: Attrs;
  inHead: boolean;
  inSvg: boolean;
  /** Where the start tag stops. For <title> and the like, the text is `html.slice(end, end + textLength)`. */
  end: number;
  textLength: number;
}

function readAttributes(html: string, from: number): { attrs: Attrs; end: number } {
  const attrs: Attrs = Object.create(null);
  let pos = from;
  while (pos < html.length) {
    const code = html.charCodeAt(pos);
    if (code === 62) return { attrs, end: pos + 1 }; // >
    if (code === 47 || code <= 32) {
      // "/" or whitespace
      pos++;
      continue;
    }
    ATTRIBUTE.lastIndex = pos;
    const match = ATTRIBUTE.exec(html);
    if (!match) {
      pos++;
      continue;
    }
    const name = (match[1] ?? '').toLowerCase();
    if (!(name in attrs)) attrs[name] = match[2] ?? match[3] ?? match[4] ?? '';
    pos = ATTRIBUTE.lastIndex;
  }
  return { attrs, end: html.length };
}

function walk(html: string, onTag: (tag: Tag) => void, onText?: (text: string) => void): void {
  let inHead = true;
  let svgDepth = 0;
  let pos = 0;
  let textStart = 0;
  const flushText = (to: number) => {
    if (onText && to > textStart) onText(html.slice(textStart, to));
  };

  while ((pos = html.indexOf('<', pos)) !== -1) {
    const isComment = html.startsWith('<!--', pos);
    if (isComment || html[pos + 1] === '!' || html[pos + 1] === '?') {
      // and <!doctype>, <?xml ?>
      flushText(pos);
      const close = isComment ? '-->' : '>';
      const end = html.indexOf(close, pos + 2);
      if (end === -1) return;
      pos = textStart = end + close.length;
      continue;
    }

    TAG_START.lastIndex = pos;
    const match = TAG_START.exec(html);
    if (!match) {
      pos++;
      continue;
    }

    flushText(pos);
    const name = (match[2] ?? '').toLowerCase();
    if (match[1]) {
      if (name === 'head' || name === 'body' || name === 'html') inHead = false;
      if (name === 'svg' && svgDepth > 0) svgDepth--;
      const end = html.indexOf('>', TAG_START.lastIndex);
      if (end === -1) return;
      pos = textStart = end + 1;
      continue;
    }

    if (!ALLOWED_IN_HEAD.has(name)) inHead = false;
    const { attrs, end } = readAttributes(html, TAG_START.lastIndex);
    pos = end;

    const tag: Tag = { name, attrs, inHead, inSvg: svgDepth > 0, end, textLength: 0 };
    if (name === 'svg' && html[end - 2] !== '/') svgDepth++;
    const rawTextEnd = RAW_TEXT_END.get(name);
    if (rawTextEnd) {
      rawTextEnd.lastIndex = pos;
      const close = rawTextEnd.exec(html);
      const stop = close ? close.index : html.length;
      tag.textLength = stop - pos;
      pos = stop;
    }
    textStart = pos;
    onTag(tag);
  }

  flushText(html.length);
}

/** The start tags in `html` whose lowercase name is in `wanted`, in document order. */
export function readTags(html: string, wanted: Set<string>): Tag[] {
  const tags: Tag[] = [];
  walk(html, (tag) => {
    if (wanted.has(tag.name)) tags.push(tag);
  });
  return tags;
}

const ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
  bull: '•',
  middot: '·',
  laquo: '«',
  raquo: '»',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  copy: '©',
  reg: '®',
  trade: '™',
};

/** Decodes the common named entities and all numeric ones. */
export function decodeEntities(text: string): string {
  return text.replace(
    /&(?:#(\d+)|#x([\da-f]+)|([a-z]+\d*));/gi,
    (whole, decimal?: string, hex?: string, name?: string) => {
      if (name) return ENTITIES[name.toLowerCase()] ?? whole;
      const code = decimal ? parseInt(decimal, 10) : parseInt(hex ?? '', 16);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    },
  );
}

/** The text a visitor can read: no tags, attributes, comments, scripts, styles or the other raw text elements. */
export function visibleText(html: string): string {
  const parts: string[] = [];
  walk(
    html,
    () => {},
    (text) => parts.push(text),
  );
  return decodeEntities(parts.join(' '));
}
