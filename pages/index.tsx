import fs from 'node:fs';
import path from 'node:path';
import { GetStaticProps } from 'next';
import React from 'react';

type Result = { score: number; steps: string; output: string };

export const getStaticProps: GetStaticProps = async () => {
  // Run the Python solver at build time and capture top results
  const { spawnSync } = await import('node:child_process');
  const solverPath = path.join(process.cwd(), 'solver.py');
  let results: Result[] = [];
  if (fs.existsSync(solverPath)) {
    const proc = spawnSync('python3', [solverPath], { encoding: 'utf-8' });
    if (proc.status === 0) {
      const lines = proc.stdout.split('\n').filter(Boolean);
      // Parse blocks: SCORE: xx  STEPS: ... then output line
      for (let i = 0; i < lines.length; i += 2) {
        const header = lines[i];
        const out = lines[i + 1] || '';
        const m = header.match(/^SCORE:\s*([0-9.]+)\s+STEPS:\s*(.+)$/);
        if (m) {
          results.push({ score: parseFloat(m[1]), steps: m[2], output: out });
        }
      }
      results = results.sort((a, b) => b.score - a.score).slice(0, 15);
    }
  }

  return { props: { results } };
};

export default function Home({ results }: { results: Result[] }) {
  const best = results[0];
  const guess = best?.output ?? '';
  return (
    <main style={{ fontFamily: 'ui-sans-serif, system-ui', padding: '2rem', lineHeight: 1.5 }}>
      <h1 style={{ fontSize: '2rem', marginBottom: '0.5rem' }}>Cipher Solver ? Norse Edition</h1>
      <p style={{ color: '#555', marginBottom: '1rem' }}>
        Top-ranked decryptions with Norse-themed pipelines. The highest-scoring candidate is shown first.
      </p>
      {best && (
        <section style={{ padding: '1rem', border: '1px solid #eee', borderRadius: 8, marginBottom: '1.5rem' }}>
          <h2 style={{ fontSize: '1.25rem', marginBottom: 8 }}>Best candidate</h2>
          <div style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
            {guess}
          </div>
          <div style={{ marginTop: 8, color: '#666' }}>Steps: {best.steps}</div>
          <div style={{ marginTop: 4, color: '#666' }}>Score: {best.score.toFixed(2)}</div>
        </section>
      )}
      <h3 style={{ fontSize: '1.1rem', marginBottom: 8 }}>Top candidates</h3>
      <ol>
        {results.map((r, idx) => (
          <li key={idx} style={{ marginBottom: '1rem' }}>
            <div style={{ fontWeight: 600 }}>{r.steps}</div>
            <div style={{ color: '#999', fontSize: 12 }}>Score: {r.score.toFixed(2)}</div>
            <div style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{r.output}</div>
          </li>
        ))}
      </ol>
    </main>
  );
}
