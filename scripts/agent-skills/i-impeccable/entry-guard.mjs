import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export function isCliEntry(metaUrl) {
  const arg = process.argv[1];
  if (!arg) return false;
  const selfPath = fileURLToPath(metaUrl);
  try {
    if (fs.realpathSync(arg) === fs.realpathSync(selfPath)) return true;
  } catch {}
  const norm = path.resolve(arg).replaceAll('\\', '/');
  const base = path.basename(selfPath);
  return (
    norm.endsWith(`/skills/i-impeccable/scripts/${base}`) ||
    norm.endsWith(`/skills/impeccable/scripts/${base}`)
  );
}

export function resolveSkillMdPath(metaUrl) {
  const arg = process.argv[1];
  if (arg) {
    const candidate = path.resolve(path.dirname(arg), '..', 'SKILL.md');
    if (fs.existsSync(candidate)) return candidate;
  }
  const selfDir = path.dirname(fileURLToPath(metaUrl));
  const sibling = path.resolve(selfDir, '..', 'SKILL.md');
  if (fs.existsSync(sibling)) return sibling;
  const repoRoot = path.resolve(selfDir, '..', '..', '..');
  for (const harness of ['.claude', '.github']) {
    const fallback = path.join(repoRoot, harness, 'skills', 'i-impeccable', 'SKILL.md');
    if (fs.existsSync(fallback)) return fallback;
  }
  return sibling;
}
