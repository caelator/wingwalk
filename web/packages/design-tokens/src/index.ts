import { DESIGN_TOKENS, DESIGN_TOKENS_CSS } from './generated-tokens.ts';

export type DesignTokensSpec = typeof DESIGN_TOKENS;
export type ThemeName = keyof DesignTokensSpec['themes'];
export type ThemePalette = DesignTokensSpec['themes'][ThemeName];

export { DESIGN_TOKENS, DESIGN_TOKENS_CSS };

export function getThemePalette(theme: ThemeName): ThemePalette {
  return DESIGN_TOKENS.themes[theme];
}

export function toCssVariables(): string {
  return DESIGN_TOKENS_CSS;
}

export const BRAND_MARK_SVG =
  '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
  '<path d="M2.5 9.2L8 3.6L13.5 9.2" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>' +
  '<path d="M4.2 12.6L8 8.7L11.8 12.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" opacity="0.72"/>' +
  '</svg>';
