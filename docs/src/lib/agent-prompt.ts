/**
 * The copy-paste agent prompt, read from the README so the site and the README
 * always show the same text. The build fails if the README section moves or
 * loses its prompt, rather than publishing a stale copy.
 */
// Resolved by Vite relative to this file: the repository's README.md.
import readme from '../../../README.md?raw';

const SECTION = '## Use with an AI agent';

function extractPrompt(markdown: string): string {
  const section = markdown.split(/\r?\n/).join('\n').split(`\n${SECTION}\n`)[1]?.split(/\n## /)[0];
  const prompt = section?.match(/```text\n([\s\S]*?)\n```/)?.[1];
  if (!prompt) {
    throw new Error(`[docs] README.md must contain a \`\`\`text prompt block under "${SECTION}".`);
  }
  return prompt;
}

export const agentPrompt = extractPrompt(readme);
