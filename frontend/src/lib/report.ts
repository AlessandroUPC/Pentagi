// @ts-ignore - html2pdf.js doesn't have types
import html2pdf from 'html2pdf.js';
import GithubSlugger from 'github-slugger';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';

import Markdown from '@/components/shared/markdown';
import type { FlowFragmentFragment, TaskFragmentFragment } from '@/graphql/types';
import { StatusType } from '@/graphql/types';
import { Log } from './log';

export type ReportProfile = 'classic' | 'pwc-executive';

export interface ReportMeta {
  clientName?: string;
  assetName?: string;
  classification?: string; // Confidencial / Uso interno, etc
  preparedFor?: string;
  preparedBy?: string;
  engagementCode?: string;
  // opcional: sobreescribir logo si luego quieres local/base64
  logoUrl?: string;
}

export interface GenerateReportOptions {
  profile?: ReportProfile;
  meta?: ReportMeta;
}

const PWC_LOGO_URL_DEFAULT =
  'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/PricewaterhouseCoopers_Logo.svg/200px-PricewaterhouseCoopers_Logo.svg.png';

const PWC_JSON_START = '<pwc_findings_json>';
const PWC_JSON_END = '</pwc_findings_json>';

/** -----------------------------
 *  Helpers generales
 *  ----------------------------- */

const getStatusEmoji = (status: StatusType): string => {
  switch (status) {
    case StatusType.Created:
      return '📝';
    case StatusType.Failed:
      return '❌';
    case StatusType.Finished:
      return '✅';
    case StatusType.Running:
      return '⚡';
    case StatusType.Waiting:
      return '⏳';
    default:
      return '📝';
  }
};

// Subir headers del input para que no rompan la jerarquía del reporte
const shiftMarkdownHeaders = (text: string, shiftBy: number): string => {
  return (text || '').replaceAll(/^(#{1,6})\s+(.+)$/gm, (_match, hashes, content) => {
    const currentLevel = hashes.length;
    const newLevel = Math.min(currentLevel + shiftBy, 6);
    return `${'#'.repeat(newLevel)} ${content}`;
  });
};

const mdEscape = (s: string): string =>
  (s || '').replace(/\|/g, '\\|').replace(/\n/g, '<br/>').trim();

const summarize = (md: string, maxLen = 240): string => {
  let s = (md || '').replace(/```[\s\S]*?```/g, ' ');
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1');
  s = s.replace(/[*_`>#-]/g, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  return s.length <= maxLen ? s : `${s.slice(0, maxLen).trim()}…`;
};

const formatDateEsPE = (d: Date): string => {
  try {
    return d.toLocaleDateString('es-PE', { year: 'numeric', month: 'long', day: '2-digit' });
  } catch {
    return d.toISOString().slice(0, 10);
  }
};

const extractCvss = (text: string): string | null => {
  const rx = /CVSS(?:\s*v\d(?:\.\d)?)?(?:\s*Base\s*Score)?\s*[:=]\s*([0-9](?:\.[0-9])?)/i;
  const m = (text || '').match(rx);
  return m ? m[1] : null;
};

const detectFrameworks = (text: string): string[] => {
  const t = (text || '').toLowerCase();
  const found = new Set<string>();

  const checks: Array<[RegExp, string]> = [
    [/\bowasp\b/i, 'OWASP'],
    [/\bapi\s*security\b/i, 'OWASP API Security'],
    [/\basvs\b/i, 'OWASP ASVS'],
    [/\bcvss\b/i, 'CVSS'],
    [/\bnist\b/i, 'NIST'],
    [/\biso\s*27001\b/i, 'ISO/IEC 27001'],
    [/\bmitre\b/i, 'MITRE ATT&CK'],
    [/\bcwe-\d+\b/i, 'CWE'],
  ];

  for (const [rx, label] of checks) {
    if (rx.test(t)) found.add(label);
  }

  return found.size ? Array.from(found) : ['OWASP', 'CVSS'];
};

const sortByNumericId = <T extends { id: any }>(arr: T[]): T[] =>
  [...(arr || [])].sort((a, b) => Number(a.id) - Number(b.id));

/** -----------------------------
 *  TOC para classic (estable y consistente)
 *  - Importante: usar UN slugger en el mismo orden de headings
 *  ----------------------------- */
const generateClassicTOC = (tasks: TaskFragmentFragment[], flow?: FlowFragmentFragment | null): string => {
  const sortedTasks = sortByNumericId(tasks || []);
  const slugger = new GithubSlugger();

  let toc = '';
  if (flow) {
    const flowEmoji = getStatusEmoji(flow.status);
    const flowHeading = `${flowEmoji} ${flow.id}. ${flow.title}`;
    // Consumimos slug para mantener consistencia (aunque no lo usemos)
    slugger.slug(flowHeading);
    toc = `# ${flowHeading}\n\n`;
  }

  if (!sortedTasks.length) return toc;

  sortedTasks.forEach((task) => {
    const taskEmoji = getStatusEmoji(task.status);
    const taskHeadingText = `${taskEmoji} ${task.id}. ${task.title}`;
    const taskAnchor = slugger.slug(taskHeadingText);

    toc += `- [${taskHeadingText}](#${taskAnchor})\n`;

    const sortedSub = sortByNumericId(task.subtasks || []);
    sortedSub.forEach((sub) => {
      const subEmoji = getStatusEmoji(sub.status);
      const subHeadingText = `${subEmoji} ${sub.id}. ${sub.title}`;
      const subAnchor = slugger.slug(subHeadingText);
      toc += `  - [${subHeadingText}](#${subAnchor})\n`;
    });
  });

  return `${toc}\n---\n\n`;
};

/** -----------------------------
 *  Classic report (tu versión, pero ordenada y consistente)
 *  ----------------------------- */
type ClassicReportOptions = { includeInputs?: boolean };
const generateClassicReport = (
  tasks: TaskFragmentFragment[],
  flow?: FlowFragmentFragment | null,
  opts: ClassicReportOptions = {},
): string => {
  const includeInputs = opts.includeInputs ?? true;

  let report = generateClassicTOC(tasks, flow);

  tasks.forEach((task) => {
    const taskEmoji = getStatusEmoji(task.status);
    report += `### ${taskEmoji} ${task.id}. ${task.title}\n\n`;

    if (includeInputs && task.input) {
      report += `#### Task Input\n\n`;
      report += `${shiftMarkdownHeaders(task.input, 3)}\n\n`;
    }

    if (task.result) report += `---\n\n${task.result}\n\n`;

    if (task.subtasks?.length) {
      task.subtasks.forEach((sub) => {
        const subEmoji = getStatusEmoji(sub.status);
        report += `#### ${subEmoji} ${sub.id}. ${sub.title}\n\n`;
        if (sub.description) report += `${sub.description}\n\n`;
        if (sub.result) report += `---\n\n${sub.result}\n\n`;
      });
    }

    report += `---\n\n`;
  });

  return report.trim();
};

const generateTechnicalAnnexOnly = (tasks: TaskFragmentFragment[], flow?: FlowFragmentFragment | null): string => {
  const sortedTasks = sortByNumericId(tasks || []);
  let out = '';

  if (flow) {
    const flowEmoji = getStatusEmoji(flow.status);
    out += `## ${flowEmoji} ${flow.id}. ${flow.title}\n\n`;
  }

  sortedTasks.forEach((task) => {
    const taskEmoji = getStatusEmoji(task.status);
    out += `### ${taskEmoji} ${task.id}. ${task.title}\n\n`;
    if (task.input) out += `**Input:**\n\n${shiftMarkdownHeaders(task.input, 2)}\n\n`;
    if (task.result) out += `**Resultado:**\n\n${task.result}\n\n`;

    const sortedSub = sortByNumericId(task.subtasks || []);
    sortedSub.forEach((sub) => {
      const subEmoji = getStatusEmoji(sub.status);
      out += `#### ${subEmoji} ${sub.id}. ${sub.title}\n\n`;
      if (sub.description) out += `${sub.description}\n\n`;
      if (sub.result) out += `${sub.result}\n\n`;
    });

    out += `---\n\n`;
  });

  return out.trim();
};

/** -----------------------------
 *  PwC JSON schema (para cuando el agente lo emita)
 *  ----------------------------- */
type PwCSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface PwCCvssV31 {
  score?: number;
  vector?: string;
}

interface PwCFrameworkMapping {
  owasp?: string[];
  cwe?: string[];
  nist?: string[];
  mitre?: string[];
  other?: string[];
}

interface PwCEvidenceItem {
  type: 'request' | 'response' | 'screenshot' | 'log' | 'command' | 'note';
  detail: string;
}

interface PwCFinding {
  id: string;
  title: string;
  status?: string;
  severity: PwCSeverity;
  cvss_v31?: PwCCvssV31;
  affected_assets?: string[];
  description?: string;
  impact?: string;
  evidence?: PwCEvidenceItem[];
  recommendation?: string;
  references?: string[];
  framework_mapping?: PwCFrameworkMapping;
}

interface PwCReportMetaJson {
  client?: string;
  target?: string;
  assessment_type?: string;
  test_type?: string;
  date?: string;
  classification?: string;
  scope?: string[];
  out_of_scope?: string[];
  limitations?: string[];
}

interface PwCExecutiveSummaryJson {
  overall_risk?: PwCSeverity | string;
  key_points?: string[];
}

interface PwCReportJson {
  report_meta?: PwCReportMetaJson;
  executive_summary?: PwCExecutiveSummaryJson;
  findings?: PwCFinding[];
}

const severityRank: Record<PwCSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const normalizeSeverity = (s?: string): PwCSeverity => {
  const v = (s || '').toLowerCase().trim();
  if (v === 'critical') return 'critical';
  if (v === 'high') return 'high';
  if (v === 'medium') return 'medium';
  if (v === 'low') return 'low';
  return 'info';
};

const extractPwcJsonBlocks = (text: string): string[] => {
  if (!text) return [];
  const blocks: string[] = [];
  let idx = 0;

  while (idx < text.length) {
    const s = text.indexOf(PWC_JSON_START, idx);
    if (s === -1) break;
    const e = text.indexOf(PWC_JSON_END, s);
    if (e === -1) break;

    const jsonStr = text.slice(s + PWC_JSON_START.length, e).trim();
    blocks.push(jsonStr);
    idx = e + PWC_JSON_END.length;
  }

  return blocks;
};

const safeJsonParse = <T,>(raw: string): T | null => {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
};

const collectPwCReports = (tasks: TaskFragmentFragment[]): PwCReportJson[] => {
  const pwcReports: PwCReportJson[] = [];

  for (const t of tasks || []) {
    for (const raw of extractPwcJsonBlocks(t?.result || '')) {
      const parsed = safeJsonParse<PwCReportJson>(raw);
      if (parsed) pwcReports.push(parsed);
    }

    for (const st of t?.subtasks || []) {
      for (const raw of extractPwcJsonBlocks(st?.result || '')) {
        const parsed = safeJsonParse<PwCReportJson>(raw);
        if (parsed) pwcReports.push(parsed);
      }
    }
  }

  return pwcReports;
};

const buildFindingsIndex = (reports: PwCReportJson[]) => {
  const findingsAll: PwCFinding[] = [];
  const meta: PwCReportMetaJson = {};
  const exec: PwCExecutiveSummaryJson = { key_points: [] };

  for (const r of reports) {
    if (r.report_meta) Object.assign(meta, r.report_meta);

    if (r.executive_summary?.overall_risk) exec.overall_risk = normalizeSeverity(r.executive_summary.overall_risk);
    if (r.executive_summary?.key_points?.length) exec.key_points!.push(...r.executive_summary.key_points);

    if (Array.isArray(r.findings)) findingsAll.push(...r.findings);
  }

  // De-dup por id
  const uniq = new Map<string, PwCFinding>();
  for (const f of findingsAll) {
    if (!f?.id) continue;
    if (!uniq.has(f.id)) uniq.set(f.id, f);
  }

  const list = Array.from(uniq.values()).map((f) => ({
    ...f,
    severity: normalizeSeverity(f.severity),
  }));

  list.sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
  return { meta, exec, findings: list };
};

/** -----------------------------
 *  PwC Executive Report (con fallback)
 *  ----------------------------- */
const generatePwcExecutiveReport = (
  tasks: TaskFragmentFragment[],
  flow?: FlowFragmentFragment | null,
  metaOpt?: ReportMeta,
): string => {
  const sortedTasks = sortByNumericId(tasks || []);
  const pwcReports = collectPwCReports(sortedTasks);
  const { meta: metaJson, exec, findings } = buildFindingsIndex(pwcReports);

  const now = new Date();
  const flowTitle = flow?.title || `Flow ${flow?.id || ''}`.trim();

  const logoUrl = metaOpt?.logoUrl || PWC_LOGO_URL_DEFAULT;

  const client = metaOpt?.clientName || metaOpt?.preparedFor || metaJson.client || 'Cliente';
  const assetName = metaOpt?.assetName || metaJson.target || flowTitle || 'Activo / Aplicación';
  const classification = metaOpt?.classification || metaJson.classification || 'Confidencial';
  const preparedBy = metaOpt?.preparedBy || 'PwC Perú – Cybersecurity';
  const engagementCode = metaOpt?.engagementCode || '';
  const dateStr = metaJson.date || formatDateEsPE(now);
  const annex = generateClassicReport(tasks, flow, { includeInputs: false });

  const allText = [
    flowTitle,
    ...sortedTasks.map((t) => `${t.title}\n${t.input || ''}\n${t.result || ''}`),
  ].join('\n\n');
  const frameworks = detectFrameworks(allText);

  // Headings para TOC con slugger (consistente con rehype-slug)
  const coverH1 = 'Informe Ejecutivo de Evaluación de Seguridad';
  const tocH1 = 'Índice';

  const sections: Array<{ title: string; content: () => string }> = [
    {
      title: '1. Introducción',
      content: () =>
        [
          `Este informe presenta los resultados de la evaluación de seguridad realizada sobre **${mdEscape(assetName)}**.`,
          `El objetivo es identificar vulnerabilidades, priorizar su remediación y proponer recomendaciones accionables.`,
        ].join('\n\n'),
    },
    {
      title: '2. Antecedentes',
      content: () =>
        [
          `Completar: contexto del cliente, motivación del servicio y supuestos relevantes.`,
          `**Cliente:** ${mdEscape(client)}`,
          engagementCode ? `**Código de engagement:** ${mdEscape(engagementCode)}` : '',
        ]
          .filter(Boolean)
          .join('\n\n'),
    },
    {
      title: '3. Alcance del servicio',
      content: () => {
        const inScope = metaJson.scope?.length
          ? `**In-scope:**\n${metaJson.scope.map((x) => `- ${x}`).join('\n')}`
          : `**In-scope:** (por completar)`;

        const outScope = metaJson.out_of_scope?.length
          ? `\n\n**Out-of-scope:**\n${metaJson.out_of_scope.map((x) => `- ${x}`).join('\n')}`
          : '';

        const limits = metaJson.limitations?.length
          ? `\n\n**Limitaciones:**\n${metaJson.limitations.map((x) => `- ${x}`).join('\n')}`
          : `\n\n**Limitaciones:** (por completar)`;

        return `${inScope}${outScope}${limits}`;
      },
    },
    {
      title: '4. Metodología y estándares',
      content: () =>
        [
          `**Referencias / marcos considerados:** ${frameworks.join(', ')}.`,
          '',
          `- **CVSS v3.1** para severidad y priorización.`,
          `- **OWASP** (Web/API) cuando aplique y mapeo a **CWE** cuando sea posible.`,
          `- Revisión de configuración, exposición y controles según el contexto (p. ej., NIST/ISO).`,
          '',
          `**Actividades típicas:** reconocimiento, identificación de superficie de ataque, pruebas de controles, validación de hallazgos y documentación con evidencia reproducible.`,
        ].join('\n'),
    },
    {
      title: '5. Resumen ejecutivo',
      content: () => {
        const overall =
          (exec.overall_risk ? normalizeSeverity(String(exec.overall_risk)) : undefined) ||
          (findings[0]?.severity ?? 'info');

        const keyPoints =
          exec.key_points?.length
            ? exec.key_points.slice(0, 8).map((k) => `- ${k}`).join('\n')
            : `- (por completar) Principales riesgos, quick wins y prioridades.`;

        return [
          `**Riesgo general:** **${String(overall).toUpperCase()}**`,
          '',
          `**Puntos clave:**`,
          keyPoints,
        ].join('\n');
      },
    },
    {
      title: '6. Resumen de hallazgos',
      content: () => {
        const counts: Record<PwCSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        for (const f of findings) counts[normalizeSeverity(f.severity)]++;

        const summaryTable = [
          `| Severidad | Cantidad |`,
          `|---|---:|`,
          `| Crítica | ${counts.critical} |`,
          `| Alta | ${counts.high} |`,
          `| Media | ${counts.medium} |`,
          `| Baja | ${counts.low} |`,
          `| Informativa | ${counts.info} |`,
        ].join('\n');

        if (!findings.length) {
          // fallback heurístico: toma tareas FAILED como “posibles hallazgos”
          const failed = sortedTasks.filter((t) => t.status === StatusType.Failed);
          const heuristic = failed.length
            ? [
                '',
                `> No se detectó bloque ${PWC_JSON_START}...${PWC_JSON_END}. Resumen heurístico basado en tareas con estado **FAILED**:`,
                '',
                `| ID | Hallazgo | CVSS | Resumen |`,
                `|---|---|---:|---|`,
                ...failed.map((t) => {
                  const cvss = extractCvss(t.result || '') || '—';
                  return `| T${t.id} | ${mdEscape(t.title)} | ${cvss} | ${mdEscape(summarize(t.result || ''))} |`;
                }),
              ].join('\n')
            : `\n\n> No hay hallazgos estructurados aún. Para reporte ejecutivo completo, configura al agente para emitir el bloque ${PWC_JSON_START}...${PWC_JSON_END}.`;

          return `${summaryTable}\n${heuristic}`;
        }

        const list = [
          '',
          `| ID | Hallazgo | Severidad | CVSS | Activo afectado |`,
          `|---|---|---|---:|---|`,
          ...findings.map((f) => {
            const cvss = f.cvss_v31?.score ?? '';
            const asset = f.affected_assets?.[0] ?? '';
            return `| ${mdEscape(f.id)} | ${mdEscape(f.title)} | ${String(f.severity).toUpperCase()} | ${cvss} | ${mdEscape(asset)} |`;
          }),
        ].join('\n');

        return `${summaryTable}\n${list}`;
      },
    },
    {
      title: '7. Hallazgos detallados',
      content: () => {
        if (!findings.length) {
          return `> Sin hallazgos estructurados. (Falta bloque ${PWC_JSON_START}...${PWC_JSON_END})`;
        }

        let out = '';
        for (const f of findings) {
          out += `## ${mdEscape(f.id)} — ${mdEscape(f.title)}\n\n`;

          out += `| Campo | Detalle |\n|---|---|\n`;
          out += `| Estado | ${mdEscape(f.status || 'abierto')} |\n`;
          out += `| Severidad | ${String(normalizeSeverity(f.severity)).toUpperCase()} |\n`;
          out += `| CVSS v3.1 | ${f.cvss_v31?.score ?? ''} ${mdEscape(f.cvss_v31?.vector || '')} |\n`;
          out += `| Activos afectados | ${mdEscape((f.affected_assets || []).join(', '))} |\n`;

          const fm = f.framework_mapping || {};
          out += `| Mapeo | OWASP: ${mdEscape((fm.owasp || []).join(', '))}<br/>CWE: ${mdEscape(
            (fm.cwe || []).join(', '),
          )}<br/>NIST: ${mdEscape((fm.nist || []).join(', '))} |\n`;
          out += `\n`;

          if (f.description) out += `**Descripción:** ${f.description}\n\n`;
          if (f.impact) out += `**Impacto:** ${f.impact}\n\n`;

          if (f.evidence?.length) {
            out += `**Evidencia (resumen):**\n`;
            out += f.evidence.slice(0, 8).map((e) => `- (${e.type}) ${e.detail}`).join('\n');
            out += `\n\n`;
          }

          if (f.recommendation) out += `**Recomendación:** ${f.recommendation}\n\n`;

          if (f.references?.length) {
            out += `**Referencias:**\n`;
            out += f.references.slice(0, 8).map((r) => `- ${r}`).join('\n');
            out += `\n\n`;
          }

          out += `---\n\n`;
        }

        return out.trim();
      },
    },
    {
      title: '8. Recomendaciones y plan de acción',
      content: () => {
        const top = findings.filter((f) => ['critical', 'high'].includes(normalizeSeverity(f.severity))).slice(0, 6);

        const quickWins = top.length
          ? top.map((f) => `- **${mdEscape(f.id)}:** ${mdEscape(f.title)}`).join('\n')
          : `- (por completar) Quick wins priorizados por severidad (CVSS).`;

        return [
          `**0–30 días (Quick wins):**`,
          quickWins,
          '',
          `**30–60 días:**`,
          `- (por completar) remediaciones estructurales / hardening.`,
          '',
          `**60–90 días:**`,
          `- (por completar) mejoras de proceso, monitoreo y controles preventivos.`,
        ].join('\n');
      },
    },
    {
      title: '9. Anexos - Evidencia técnica',
      content: () => generateTechnicalAnnexOnly(sortedTasks, flow),
    },
  ];

  // Construir slugs en el mismo orden de headings del documento
  const slugger = new GithubSlugger();
  slugger.slug(coverH1);
  if (flowTitle) slugger.slug(flowTitle);
  slugger.slug(tocH1);

  const sectionSlugs = sections.map((s) => ({
    title: s.title,
    slug: slugger.slug(s.title),
  }));

  const toc = [
    `# ${tocH1}`,
    ...sectionSlugs.map((s) => `- [${s.title}](#${s.slug})`),
    '',
    '<div class="page-break"></div>',
  ].join('\n');

  const cover = [
    `![PwC Logo](${logoUrl})`,
    '',
    `# ${coverH1}`,
    flowTitle ? `## ${flowTitle}` : '',
    '',
    `**Cliente:** ${mdEscape(client)}  `,
    `**Activo / Aplicación:** ${mdEscape(assetName)}  `,
    `**Fecha:** ${mdEscape(String(dateStr))}  `,
    `**Clasificación:** ${mdEscape(classification)}  `,
    `**Preparado por:** ${mdEscape(preparedBy)}  `,
    engagementCode ? `**Engagement:** ${mdEscape(engagementCode)}  ` : '',
    '',
    '<div class="page-break"></div>',
  ]
    .filter(Boolean)
    .join('\n');

  const body = sections
    .map((s) => {
      return [`# ${s.title}`, '', s.content(), '', ''].join('\n');
    })
    .join('\n');

  return `${cover}\n\n${toc}\n\n${body}`.trim();
};

/** -----------------------------
 *  Public API: generateReport
 *  ----------------------------- */
export const generateReport = (
  tasks: TaskFragmentFragment[],
  flow?: FlowFragmentFragment | null,
  options: GenerateReportOptions = {},
): string => {
  const profile = options.profile || 'classic';
  if (profile === 'pwc-executive') return generatePwcExecutiveReport(tasks, flow, options.meta);
  return generateClassicReport(tasks, flow);
};

/** -----------------------------
 *  File helpers
 *  ----------------------------- */
export const generateFileName = (flow: FlowFragmentFragment): string => {
  const flowId = flow.id;
  const flowTitle = flow.title
    .replaceAll(/[^\w\s.-]/g, '_')
    .replaceAll(/[\s\u2000-\u200B]+/g, '_')
    .toLowerCase()
    .slice(0, 150)
    .replace(/_+$/, '');

  const now = new Date();
  const year = now.getFullYear();
  const month = String(now.getMonth() + 1).padStart(2, '0');
  const day = String(now.getDate()).padStart(2, '0');
  const hours = String(now.getHours()).padStart(2, '0');
  const minutes = String(now.getMinutes()).padStart(2, '0');
  const seconds = String(now.getSeconds()).padStart(2, '0');
  const datetime = `${year}${month}${day}${hours}${minutes}${seconds}`;

  return `report_flow_${flowId}_${flowTitle}_${datetime}`;
};

export const downloadTextFile = (content: string, fileName: string, mimeType = 'text/plain'): void => {
  try {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);

    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.style.display = 'none';

    document.body.append(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
  } catch (error) {
    Log.error('Failed to download file:', error);
    throw error;
  }
};

export const copyToClipboard = async (text: string): Promise<boolean> => {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (error) {
    Log.error('Failed to copy to clipboard:', error);
    return false;
  }
};

/** -----------------------------
 *  PDF generation
 *  ----------------------------- */

const convertMarkdownToHTML = (markdownContent: string): string => {
  const markdownElement = createElement(Markdown, {
    children: markdownContent,
    className: 'prose prose-sm max-w-none',
  });

  return renderToString(markdownElement);
};

const getApplicationStyles = (): string => {
  // Guard por si se ejecuta fuera del browser
  if (typeof document === 'undefined') return '';

  const styleSheets = Array.from(document.styleSheets);
  let allStyles = '';

  try {
    styleSheets.forEach((styleSheet) => {
      try {
        if (styleSheet.cssRules) {
          Array.from(styleSheet.cssRules).forEach((rule) => {
            allStyles += `${rule.cssText}\n`;
          });
        }
      } catch (e) {
        // cross-origin
        // eslint-disable-next-line no-console
        console.warn('Could not access stylesheet rules:', e);
      }
    });
  } catch (error) {
    // eslint-disable-next-line no-console
    console.warn('Error extracting styles:', error);
  }

  const pdfSpecificStyles = `
    .page-break {
      page-break-after: always !important;
      break-after: page !important;
    }

    img[alt="PwC Logo"]{
      display:block;
      margin: 0 auto 24px auto !important;
      max-width: 220px !important;
      height:auto !important;
    }

    table{
      border-collapse:collapse !important;
      width:100% !important;
      margin: 12px 0 18px 0 !important;
    }
    th, td{
      border:1px solid #ddd !important;
      padding:8px !important;
      vertical-align:top !important;
    }
    th{ background:#f4f4f4 !important; font-weight:600 !important; }

    pre{
      white-space: pre-wrap !important;
      word-wrap: break-word !important;
    }

    @media print {
      body {
        padding: 16px !important;
        font-size: 12px !important;
      }

      h1, h2, h3, h4, h5, h6 {
        break-after: avoid !important;
        page-break-after: avoid !important;
      }

      pre, blockquote, table, img {
        break-inside: avoid !important;
        page-break-inside: avoid !important;
      }

      tr {
        break-inside: avoid !important;
        page-break-inside: avoid !important;
      }
    }
  `;

  return allStyles + pdfSpecificStyles;
};

const createPDFDocument = (htmlContent: string): string => {
  const styles = getApplicationStyles();

  return `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PentAGI Report</title>
  <style>${styles}</style>
</head>
<body>
  <div class="prose prose-sm max-w-none">
    ${htmlContent}
  </div>
</body>
</html>`;
};

const generatePDF = async (
  content: string,
  options: { filename?: string; outputType: 'blob' | 'save' },
): Promise<Blob | void> => {
  try {
    const htmlContent = convertMarkdownToHTML(content);
    const fullHTML = createPDFDocument(htmlContent);

    const pdfOptions = {
      filename: options.filename,
      html2canvas: {
        allowTaint: false,
        backgroundColor: '#ffffff',
        letterRendering: true,
        scale: 2,
        useCORS: true,
      },
      image: { quality: 0.98, type: 'jpeg' as const },
      jsPDF: {
        compress: true,
        format: 'a4',
        orientation: 'portrait' as const,
        unit: 'mm',
      },
      margin: [5, 5, 5, 5] as [number, number, number, number],
      pagebreak: { mode: ['avoid-all', 'css', 'legacy'] },
    };

    const pdf = html2pdf().set(pdfOptions).from(fullHTML);

    if (options.outputType === 'save') {
      await pdf.save();
      return;
    }

    return await pdf.outputPdf('blob');
  } catch (error) {
    Log.error('Failed to generate PDF:', error);
    throw error;
  }
};

export const generatePDFFromMarkdown = async (content: string, fileName: string): Promise<void> => {
  await generatePDF(content, { filename: fileName, outputType: 'save' });
};

export const generatePDFBlob = async (content: string): Promise<Blob> => {
  const blob = await generatePDF(content, { outputType: 'blob' });
  if (!blob) throw new Error('Failed to generate PDF blob');
  return blob;
};
