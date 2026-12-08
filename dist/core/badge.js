/**
 * Self-contained, crisp SVG status badge renderer for CRA-Switch trust portals
 * and repository README embeds (zero external dependencies).
 */

                                                  
import { escapeXml } from './enisa.js';

                         
              
                  
                 
                    

                                    
                
                 
 

                      
                    
                
                   
 

function resolveBadgeTheme(status             )             {
  switch (status) {
    case 'clean':
    case 'verified':
    case 'compliant':
      return {
        rightText: 'verified',
        color: '#059669',
        dotColor: '#a7f3d0',
      };
    case 'not_affected':
      return {
        rightText: 'verified (vex)',
        color: '#059669',
        dotColor: '#a7f3d0',
      };
    case 'triage_required':
      return {
        rightText: 'under investigation',
        color: '#d97706',
        dotColor: '#fde68a',
      };
    case 'under_investigation':
      return {
        rightText: 'investigating',
        color: '#d97706',
        dotColor: '#fde68a',
      };
    case 'confirmed_exploited':
      return {
        rightText: 'active advisory',
        color: '#dc2626',
        dotColor: '#fecaca',
      };
    case 'alert_active':
    case 'action_required_24h':
      return {
        rightText: '24h alert active',
        color: '#dc2626',
        dotColor: '#fecaca',
      };
    case 'unmonitored':
    case 'unscanned':
      return {
        rightText: 'unmonitored',
        color: '#64748b',
        dotColor: '#cbd5e1',
      };
  }
}

function estimateTextWidth(text        , bold = false)         {
  let width = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? '';
    if ('ilIj1|.,:!;\'"'.includes(ch)) width += 4.3;
    else if ('frt()[]'.includes(ch)) width += 5.0;
    else if ('mwMW@%'.includes(ch)) width += 10.4;
    else if (ch >= 'A' && ch <= 'Z') width += 8.2;
    else width += 7.2;
  }
  return Math.ceil(bold ? width * 1.08 : width);
}

/**
 * Renders a crisp, self-contained SVG badge for CRA Article 14 status.
 * Supports `verified`, `alert_active`, `unmonitored`, and all `RepoStatusLevel` values.
 * If `label` is a string, it customizes the left badge label; pass `{ left, right }`
 * to customize either side.
 */
export function renderStatusBadgeSvg(
  status             ,
  label                             ,
)         {
  const theme = resolveBadgeTheme(status);
  const leftText =
    typeof label === 'string'
      ? label.trim() || 'EU CRA Art. 14'
      : label?.left?.trim() || 'EU CRA Art. 14';
  const rightText =
    typeof label === 'object' && label?.right?.trim()
      ? label.right.trim()
      : theme.rightText;

  const escapedLeft = escapeXml(leftText);
  const escapedRight = escapeXml(rightText);
  const ariaLabel = escapeXml(`${leftText}: ${rightText}`);

  const leftPadding = 16;
  const dotRadius = 3;
  const dotLeftOffset = 10; // dot left edge at leftWidth + 7, right edge at leftWidth + 13
  const dotToTextGap = 6; // guaranteed >= 6px breathing room between dot and text
  const rightTrailingPadding = 10;

  const leftTextWidth = estimateTextWidth(leftText, false);
  const rightTextWidth = estimateTextWidth(rightText, true);

  const leftWidth = Math.max(64, leftTextWidth + leftPadding);
  const rightTextOffset = dotLeftOffset + dotRadius + dotToTextGap; // 19px from leftWidth
  const rightWidth = Math.max(68, rightTextOffset + rightTextWidth + rightTrailingPadding);
  const totalWidth = leftWidth + rightWidth;

  const leftCenterX = Math.round(leftWidth / 2);
  const dotX = leftWidth + dotLeftOffset;
  const rightTextStartX = leftWidth + rightTextOffset;

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${ariaLabel}">`,
    `  <title>${ariaLabel}</title>`,
    '  <linearGradient id="s" x2="0" y2="100%">',
    '    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>',
    '    <stop offset="1" stop-opacity=".12"/>',
    '  </linearGradient>',
    '  <clipPath id="r">',
    `    <rect width="${totalWidth}" height="20" rx="3" fill="#fff"/>`,
    '  </clipPath>',
    '  <g clip-path="url(#r)">',
    `    <rect width="${leftWidth}" height="20" fill="#0f172a"/>`,
    `    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${theme.color}"/>`,
    `    <rect width="${totalWidth}" height="20" fill="url(#s)"/>`,
    '  </g>',
    `  <circle cx="${dotX}" cy="10" r="${dotRadius}" fill="${theme.dotColor}"/>`,
    '  <g fill="#fff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">',
    `    <text aria-hidden="true" text-anchor="middle" x="${leftCenterX}" y="15" fill="#010101" fill-opacity=".3">${escapedLeft}</text>`,
    `    <text text-anchor="middle" x="${leftCenterX}" y="14" fill="#f8fafc">${escapedLeft}</text>`,
    `    <text aria-hidden="true" text-anchor="start" x="${rightTextStartX}" y="15" fill="#010101" fill-opacity=".3" font-weight="600">${escapedRight}</text>`,
    `    <text text-anchor="start" x="${rightTextStartX}" y="14" fill="#ffffff" font-weight="600">${escapedRight}</text>`,
    '  </g>',
    '</svg>',
  ].join('\n');
}
