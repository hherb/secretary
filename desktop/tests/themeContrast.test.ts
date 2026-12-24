import { describe, expect, it } from 'vitest';
import themeCss from '../src/theme.css?raw';
import refreshCss from '../src/visual-refresh.css?raw';

// WCAG AA contrast for text laid over a primary (#529) or danger (#889) fill.
// Each stylesheet layer is checked on its own: visual-refresh.css overrides
// theme.css today, but a failing pair in theme.css is one removed import away
// from shipping.

const AA_NORMAL_TEXT = 4.5;
// The trailing ` {` matters: theme.css's header comment names the media query
// in prose, and matching that would silently re-read the light block.
const DARK_MEDIA = '@media (prefers-color-scheme: dark) {';

function rootStart(css: string, from: number): number {
  const start = css.indexOf(':root {', from);
  if (start < 0) throw new Error('no :root block found');
  return start;
}

function rootBlock(css: string, from: number): string {
  const start = rootStart(css, from);
  return css.slice(start, css.indexOf('}', start));
}

function token(block: string, name: string): string {
  const m = block.match(new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{3,6})\\s*;`));
  if (!m) throw new Error(`token --${name} missing`);
  return m[1];
}

function luminance(hex: string): number {
  let h = hex.slice(1);
  if (h.length === 3) h = [...h].map((c) => c + c).join('');
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(h.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe('contrast helper', () => {
  it('matches the WCAG reference ratios', () => {
    expect(contrast('#000', '#fff')).toBeCloseTo(21, 5);
    // The two figures #529 reported.
    expect(contrast('#fff', '#2563eb')).toBeCloseTo(5.17, 2);
    expect(contrast('#fff', '#60a5fa')).toBeCloseTo(2.54, 2);
  });
});

describe.each([
  ['theme.css', themeCss],
  ['visual-refresh.css', refreshCss]
])('%s', (_name, css) => {
  const darkAt = css.indexOf(DARK_MEDIA);
  it('has a dark-theme block distinct from the light one', () => {
    expect(darkAt).toBeGreaterThan(0);
    expect(rootStart(css, darkAt)).toBeGreaterThan(rootStart(css, 0));
  });

  // The token only helps if fills use it: theme.css's buttons hard-coded
  // `color: white` over --color-primary until #529.
  it('every rule with a primary fill takes its text colour from --color-on-primary', () => {
    const { fills, offenders } = fillOffenders(css, 'color-primary(-hover)?', 'color-on-primary');
    // Floor: a parse that finds no fills would pass the check below vacuously.
    expect(fills).toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });

  // Only theme.css paints a danger fill today (the two dialogs' destructive
  // buttons); the floor for this parse is the theme.css-only test below.
  it('every rule with a danger fill takes its text colour from --color-on-danger', () => {
    expect(fillOffenders(css, 'color-danger', 'color-on-danger').offenders).toEqual([]);
  });

  describe.each([
    ['light', () => rootBlock(css, 0)],
    ['dark', () => rootBlock(css, darkAt)]
  ])('%s theme', (_theme, block) => {
    it.each([
      ['color-on-primary', 'color-primary'],
      ['color-on-primary', 'color-primary-hover'],
      // #889: white over the dark theme's light red was 2.34:1 as shipped.
      ['color-on-danger', 'color-danger']
    ])('--%s over --%s meets WCAG AA', (fg, fill) => {
      const b = block();
      expect(contrast(token(b, fg), token(b, fill))).toBeGreaterThanOrEqual(AA_NORMAL_TEXT);
    });
  });
});

it('theme.css has danger fills for the on-danger rule to check', () => {
  expect(fillOffenders(themeCss, 'color-danger', 'color-on-danger').fills).toBeGreaterThan(0);
});

// Rules whose background is `var(--<fill>)`, and any colour they set other
// than `var(--<on>)`. `fill` is a regex fragment; the closing `\)` keeps
// `color-danger` from matching `--color-danger-bg`.
function fillOffenders(css: string, fill: string, on: string) {
  const rules = css
    .split('}')
    .filter((rule) => new RegExp(`background(-color)?:\\s*var\\(--${fill}\\)`).test(rule));
  const offenders = rules.flatMap((rule) => {
    const colors = [...rule.matchAll(/(?:^|[;{\s])color:\s*([^;]+);/g)].map((m) => m[1].trim());
    // A rule setting no colour inherits --color-text (light in dark mode):
    // allowed only on a :hover state, whose base rule sets the colour.
    if (colors.length === 0) return rule.includes(':hover') ? [] : [rule.trim()];
    return colors.filter((value) => value !== `var(--${on})`);
  });
  return { fills: rules.length, offenders };
}
