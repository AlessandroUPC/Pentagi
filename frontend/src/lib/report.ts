// @ts-ignore - html2pdf.js doesn't have types
import GithubSlugger from 'github-slugger';
import html2pdf from 'html2pdf.js';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';

import type { FlowFragmentFragment, TaskFragmentFragment } from '@/graphql/types';

import Markdown from '@/components/shared/markdown';
import { StatusType } from '@/graphql/types';
import { Log } from './log';

export type ReportProfile = 'classic' | 'pwc-executive';

export interface ReportMeta {
  clientName?: string;
  assetName?: string;
  classification?: string;   // Confidencial / Uso interno, etc
  preparedFor?: string;
  preparedBy?: string;
  engagementCode?: string;
}

export interface GenerateReportOptions {
  profile?: ReportProfile;
  meta?: ReportMeta;
}

const PWC_LOGO_URL =
  'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/PricewaterhouseCoopers_Logo.svg/200px-PricewaterhouseCoopers_Logo.svg.png';



// Helper function to get emoji for status
const getStatusEmoji = (status: StatusType): string => {
    switch (status) {
        case StatusType.Created: {
            return '📝';
        }

        case StatusType.Failed: {
            return '❌';
        }

        case StatusType.Finished: {
            return '✅';
        }

        case StatusType.Running: {
            return '⚡';
        }

        case StatusType.Waiting: {
            return '⏳';
        }

        default: {
            return '📝';
        }
    }
};

// Helper function to shift markdown headers by specified levels
const shiftMarkdownHeaders = (text: string, shiftBy: number): string => {
    return text.replaceAll(/^(#{1,6})\s+(.+)$/gm, (match, hashes, content) => {
        const currentLevel = hashes.length;
        const newLevel = Math.min(currentLevel + shiftBy, 6); // Max level is 6
        const newHashes = '#'.repeat(newLevel);

        return `${newHashes} ${content}`;
    });
};

// Helper function to create anchor link from text using the same algorithm as rehype-slug
const createAnchor = (text: string): string => {
    const slugger = new GithubSlugger();

    return slugger.slug(text);
};

// Helper function to generate table of contents
const generateTableOfContents = (tasks: TaskFragmentFragment[], flow?: FlowFragmentFragment | null): string => {
    let toc = '';

    // Add flow header as H1 if flow data is available
    if (flow) {
        const flowEmoji = getStatusEmoji(flow.status);
        toc = `# ${flowEmoji} ${flow.id}. ${flow.title}\n\n`;
    }

    if (!tasks || tasks.length === 0) {
        return toc;
    }

    const sortedTasks = [...tasks].sort((a, b) => +a.id - +b.id);

    sortedTasks.forEach((task) => {
        const taskEmoji = getStatusEmoji(task.status);
        const taskTitle = `${taskEmoji} ${task.id}. ${task.title}`;
        // Create anchor from the same text that will be used in the heading (including emoji)
        const taskAnchor = createAnchor(`${taskEmoji} ${task.id}. ${task.title}`);

        toc += `- [${taskTitle}](#${taskAnchor})\n`;

        // Add subtasks to TOC (removed input headers from TOC)
        if (task.subtasks && task.subtasks.length > 0) {
            const sortedSubtasks = [...task.subtasks].sort((a, b) => +a.id - +b.id);

            sortedSubtasks.forEach((subtask) => {
                const subtaskEmoji = getStatusEmoji(subtask.status);
                const subtaskTitle = `${subtaskEmoji} ${subtask.id}. ${subtask.title}`;
                // Create anchor from the same text that will be used in the heading (including emoji)
                const subtaskAnchor = createAnchor(`${subtaskEmoji} ${subtask.id}. ${subtask.title}`);
                toc += `  - [${subtaskTitle}](#${subtaskAnchor})\n`;
            });
        }
    });

    return `${toc}\n---\n\n`;
};

const formatDateEsPE = (d: Date): string => {
  try {
    return d.toLocaleDateString('es-PE', { year: 'numeric', month: 'long', day: '2-digit' });
  } catch {
    return d.toISOString().slice(0, 10);
  }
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
  ];

  for (const [rx, label] of checks) {
    if (rx.test(t)) found.add(label);
  }

  return found.size ? Array.from(found) : ['OWASP', 'CVSS'];
};

const extractCvss = (text: string): string | null => {
  const rx = /CVSS(?:\s*v\d(?:\.\d)?)?(?:\s*Base\s*Score)?\s*[:=]\s*([0-9](?:\.[0-9])?)/i;
  const m = (text || '').match(rx);
  return m ? m[1] : null;
};

const summarize = (md: string, maxLen = 240): string => {
  let s = (md || '').replace(/```[\s\S]*?```/g, ' ');
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1');
  s = s.replace(/[*_`>#-]/g, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  return s.length <= maxLen ? s : `${s.slice(0, maxLen).trim()}…`;
};

const generateClassicReport = (tasks: TaskFragmentFragment[], flow?: FlowFragmentFragment | null): string => {
  // ← aquí puedes dejar tu implementación actual tal cual (la tuya ya está OK)
  let report = generateTableOfContents(tasks, flow);

  tasks.forEach((task) => {
    const taskEmoji = getStatusEmoji(task.status);
    report += `### ${taskEmoji} ${task.id}. ${task.title}\n\n`;
    if (task.input) {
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

const generatePwcExecutiveReport = (
  tasks: TaskFragmentFragment[],
  flow?: FlowFragmentFragment | null,
  meta?: ReportMeta
): string => {
  const now = new Date();
  const flowTitle = flow?.title || `Flow ${flow?.id || ''}`.trim();

  const preparedBy = meta?.preparedBy || 'PwC Perú – Cybersecurity';
  const preparedFor = meta?.preparedFor || meta?.clientName || 'Cliente (por confirmar)';
  const assetName = meta?.assetName || flowTitle || 'Activo (por confirmar)';
  const classification = meta?.classification || 'Confidencial';

  const allText = [
    flowTitle,
    ...tasks.map(t => `${t.title}\n${t.input || ''}\n${t.result || ''}`),
  ].join('\n\n');

  const frameworks = detectFrameworks(allText);

  // Carátula + estructura PwC
  const cover = [
    `![PwC Logo](${PWC_LOGO_URL})`,
    '',
    '# Informe Ejecutivo de Evaluación de Seguridad',
    `## ${flowTitle}`,
    '',
    `**Cliente:** ${preparedFor}  `,
    `**Activo / Aplicación:** ${assetName}  `,
    `**Fecha:** ${formatDateEsPE(now)}  `,
    `**Clasificación:** ${classification}  `,
    `**Preparado por:** ${preparedBy}`,
    '',
    '<div class="page-break"></div>',
  ].join('\n');

  const toc = [
    '# Índice',
    '- [1. Resumen ejecutivo](#1-resumen-ejecutivo)',
    '- [2. Antecedentes](#2-antecedentes)',
    '- [3. Alcance del servicio](#3-alcance-del-servicio)',
    '- [4. Metodología y estándares](#4-metodología-y-estándares)',
    '- [5. Resumen de hallazgos](#5-resumen-de-hallazgos)',
    '- [6. Hallazgos detallados](#6-hallazgos-detallados)',
    '- [7. Recomendaciones y plan de acción](#7-recomendaciones-y-plan-de-acción)',
    '- [8. Anexos - Evidencia técnica](#8-anexos---evidencia-técnica)',
    '',
    '<div class="page-break"></div>',
  ].join('\n');

  // Resumen de hallazgos (heurístico)
  const failed = tasks.filter(t => String(t.status).toLowerCase().includes('fail'));
  const findingsTable =
    failed.length === 0
      ? '_No se detectaron tareas marcadas como fallo. Si existen hallazgos en el contenido técnico, ajustar este resumen._'
      : [
          '| ID | Hallazgo | CVSS | Resumen |',
          '|---|---:|---:|---|',
          ...failed.map(t => {
            const cvss = extractCvss(t.result || '') || '—';
            return `| T${t.id} | ${t.title.replace(/\|/g,'\\|')} | ${cvss} | ${summarize(t.result || '')} |`;
          }),
        ].join('\n');

  // Anexo técnico (dump completo)
  const annex = generateClassicReport(tasks, flow);

  const body = [
    toc,
    '# 1. Resumen ejecutivo',
    `Este informe resume los resultados de la evaluación de seguridad realizada sobre **${assetName}**.`,
    '',
    `**Frameworks / referencias:** ${frameworks.join(', ')}.`,
    '',
    '# 2. Antecedentes',
    'Completar: contexto del cliente, motivación del servicio, restricciones, supuestos.',
    '',
    '# 3. Alcance del servicio',
    'Completar: qué se evaluó (web, API, infra, cloud), qué quedó fuera, ventana de pruebas.',
    '',
    '# 4. Metodología y estándares',
    'Completar: pasos de evaluación, herramientas, límites, criterios de severidad (CVSS).',
    '',
    '# 5. Resumen de hallazgos',
    findingsTable,
    '',
    '# 6. Hallazgos detallados',
    'Completar: cada hallazgo con impacto, evidencia, recomendación y CVSS.',
    '',
    '# 7. Recomendaciones y plan de acción',
    'Completar: quick wins + plan 30/60/90.',
    '',
    '# 8. Anexos - Evidencia técnica',
    annex,
  ].join('\n\n');

  return `${cover}\n\n${body}`.trim();
};

// Helper function to generate report content
export const generateReport = (
  tasks: TaskFragmentFragment[],
  flow?: FlowFragmentFragment | null,
  options: GenerateReportOptions = {},
): string => {
  const profile = options.profile || 'classic';

  if (profile === 'pwc-executive') {
    return generatePwcExecutiveReport(tasks, flow, options.meta);
  }

  return generateClassicReport(tasks, flow);
};

export const generateFileName = (flow: FlowFragmentFragment): string => {
    const flowId = flow.id;
    const flowTitle = flow.title
        // Replace any invalid file name characters and whitespace with underscore
        .replaceAll(/[^\w\s.-]/g, '_')
        // Replace spaces, non-breaking spaces, and line breaks with underscore
        .replaceAll(/[\s\u2000-\u200B]+/g, '_')
        // Convert to lowercase
        .toLowerCase()
        // Trim to 150 characters
        .slice(0, 150)
        // Remove trailing underscores
        .replace(/_+$/, '');

    // DATETIME in format YYYYMMDDHHMMSS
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

// Helper function to download text content as file
export const downloadTextFile = (content: string, fileName: string, mimeType = 'text/plain'): void => {
    try {
        // Create blob with content
        const blob = new Blob([content], { type: mimeType });

        // Create temporary URL
        const url = URL.createObjectURL(blob);

        // Create temporary download link
        const link = document.createElement('a');
        link.href = url;
        link.download = fileName;
        link.style.display = 'none';

        // Add to DOM, click, and remove
        document.body.append(link);
        link.click();
        link.remove();

        // Clean up URL
        URL.revokeObjectURL(url);
    } catch (error) {
        Log.error('Failed to download file:', error);
        throw error;
    }
};

// Helper function to copy text to clipboard
export const copyToClipboard = async (text: string): Promise<boolean> => {
    try {
        await navigator.clipboard.writeText(text);

        return true;
    } catch (error) {
        Log.error('Failed to copy to clipboard:', error);

        return false;
    }
};

// Helper function to convert markdown to HTML using our existing Markdown component
const convertMarkdownToHTML = (markdownContent: string): string => {
    // Use our existing Markdown component with light theme
    const markdownElement = createElement(Markdown, {
        children: markdownContent,
        className: 'prose prose-sm max-w-none', // Force light theme, no dark mode
    });

    // Render to HTML string
    const renderedHTML = renderToString(markdownElement);

    return renderedHTML;
};

// Get the current application's CSS styles for PDF
const getApplicationStyles = (): string => {
    // Extract styles from the current document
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
                // Handle cross-origin stylesheets or other access issues
                console.warn('Could not access stylesheet rules:', e);
            }
        });
    } catch (error) {
        console.warn('Error extracting styles:', error);
    }

    // Add base PDF-specific styles
    const pdfSpecificStyles = `
        /* PDF-specific overrides */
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

        /* Print optimizations */
        @media print {
            body {
                padding: 16px !important;
                font-size: 12px !important;
            }

            h1, h2, h3, h4, h5, h6 {
                break-after: avoid !important;
                page-break-after: avoid !important;
            }

            pre, blockquote, table {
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

// Helper function to create complete HTML document for PDF
const createPDFDocument = (htmlContent: string): string => {
    const styles = getApplicationStyles();

    return `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PentAGI Report</title>
    <style>
        ${styles}
    </style>
</head>
<body>
    <div class="prose prose-sm max-w-none">
        ${htmlContent}
    </div>
</body>
</html>`;
};

// Base function to generate PDF with configurable output
const generatePDF = async (
    content: string,
    options: {
        filename?: string;
        outputType: 'blob' | 'save';
    },
): Promise<Blob | void> => {
    try {
        // Convert markdown to HTML using our Markdown component
        const htmlContent = convertMarkdownToHTML(content);

        // Create complete HTML document with current app styles
        const fullHTML = createPDFDocument(htmlContent);

        // Configure html2pdf options for high quality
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
            margin: [5, 5, 5, 5] as [number, number, number, number], // top, right, bottom, left in mm
            pagebreak: { mode: ['avoid-all', 'css', 'legacy'] },
        };

        const pdf = html2pdf().set(pdfOptions).from(fullHTML);

        if (options.outputType === 'save') {
            await pdf.save();
        } else {
            return await pdf.outputPdf('blob');
        }
    } catch (error) {
        Log.error('Failed to generate PDF:', error);
        throw error;
    }
};

// Main function to generate PDF from markdown content and download it
export const generatePDFFromMarkdown = async (content: string, fileName: string): Promise<void> => {
    await generatePDF(content, {
        filename: fileName,
        outputType: 'save',
    });
};

// Function to generate PDF as blob for viewing (not used)
export const generatePDFBlob = async (content: string): Promise<Blob> => {
    const blob = await generatePDF(content, {
        outputType: 'blob',
    });

    if (!blob) {
        throw new Error('Failed to generate PDF blob');
    }

    return blob;
};
