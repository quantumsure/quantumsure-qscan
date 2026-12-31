import fs from 'node:fs/promises';
import path from 'node:path';
import fg from 'fast-glob';

const CRYPTO_LIBS = [
  'crypto', 'node:crypto', 'jsonwebtoken', 'jose',
  'bcrypt', 'bcryptjs', 'node-forge', 'crypto-js', 'argon2', 'elliptic'
];

const CRYPTO_CALL_REGEX = /\b(createCipheriv|createDecipheriv|generateKeyPair|generateKeyPairSync|createSign|createVerify|createHash|pbkdf2|RSA|RS256|ES256|MD5|SHA-?1|TLSv1)\b/i;

function redactSecrets(snippet) {
  return snippet
    .replace(/-----BEGIN [A-Z ]+-----([\s\S]*?)-----END [A-Z ]+-----/g, '[REDACTED_PEM_BLOCK]')
    .replace(/(secret|password|key|token)\s*[:=]\s*['"`][^'"`]+['"`]/gi, '$1: "[REDACTED]"');
}

export async function extractCryptoInventory(targetDir) {
  const inventory = {
    dependencies: [],
    findings: []
  };

  // 1. Check package.json dependencies
  const pkgPath = path.join(targetDir, 'package.json');
  try {
    const pkg = JSON.parse(await fs.readFile(pkgPath, 'utf8'));
    const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
    inventory.dependencies = Object.keys(allDeps)
      .filter(dep => CRYPTO_LIBS.includes(dep))
      .map(name => ({ name, version: allDeps[name] }));
  } catch {
    // No package.json in root, continue scanning source files
  }

  // 2. Scan JS/TS/config files
  const files = await fg(['**/*.{js,mjs,cjs,ts,jsx,tsx,env,nginx,conf}'], {
    cwd: targetDir,
    ignore: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/.git/**'],
    absolute: true
  });

  for (const file of files) {
    const content = await fs.readFile(file, 'utf8');
    const lines = content.split(/\r?\n/);

    lines.forEach((line, idx) => {
      if (CRYPTO_CALL_REGEX.test(line)) {
        const start = Math.max(0, idx - 2);
        const end = Math.min(lines.length, idx + 3);
        const rawSnippet = lines.slice(start, end).join('\n');

        inventory.findings.push({
          file: path.relative(targetDir, file),
          line: idx + 1,
          snippet: redactSecrets(rawSnippet)
        });
      }
    });
  }

  return inventory;
}
