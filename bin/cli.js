#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { extractCryptoInventory } from '../src/extractor.js';

const targetDir = path.resolve(process.argv[2] || '.');
const apiKey = process.env.PQC_API_KEY;
const apiUrl = process.env.PQC_API_URL || 'https://api.yourstartup.in/v1/analyze';

async function run() {
  if (!apiKey) {
    console.error('Error: Set PQC_API_KEY in your environment.');
    process.exit(1);
  }

  console.log(`Scanning ${targetDir}...`);
  const inventory = await extractCryptoInventory(targetDir);

  if (inventory.findings.length === 0 && inventory.dependencies.length === 0) {
    console.log('No cryptographic calls or dependencies detected.');
    return;
  }

  console.log(
    `Found ${inventory.dependencies.length} crypto deps and ${inventory.findings.length} call sites. Analyzing...`
  );

  // Send ONLY redacted metadata & short snippets to your backend
  const res = await fetch(apiUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`
    },
    body: JSON.stringify(inventory)
  });

  if (!res.ok) {
    console.error(`API Error (${res.status}): ${await res.text()}`);
    process.exit(1);
  }

  const result = await res.json();

  // Print terminal summary
  console.log('\n--- Quantum Readiness Summary ---');
  for (const item of result.findings) {
    console.log(`[${item.risk.toUpperCase()}] ${item.file}:${item.line} — ${item.algorithm}`);
    console.log(`  Action: ${item.recommendation}\n`);
  }

  // Save machine-readable CBOM locally
  const outPath = path.join(targetDir, 'cbom.cdx.json');
  await fs.writeFile(outPath, JSON.stringify(result.cbom, null, 2));
  console.log(`Saved CBOM report to ${outPath}`);
}

run().catch(err => {
  console.error(err);
  process.exit(1);
});
