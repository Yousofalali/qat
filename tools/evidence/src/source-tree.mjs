import {
  canonicalJson,
  collectFilesByPatterns,
  hashFileForTree,
  sha256Hex,
} from './util.mjs';

/**
 * Deterministic source snapshot: LF-normalised text hashes + exact binary hashes.
 * The digest is bound into every receipt as `issuer.treeSha256` and `MANIFEST.json sourceTree.digest`.
 */
export function collectSourceTree(repoRoot, patterns) {
  const entries = collectFilesByPatterns(repoRoot, patterns).map(({ rel, abs }) => {
    const hash = hashFileForTree(abs, rel);
    return { path: rel, sha256: hash.sha256, size: hash.size };
  });
  const body = {
    schema: 'qat.source-tree.v1',
    algorithm: 'sha256',
    normalization: 'lf-text-exact-binary',
    patterns: [...patterns],
    fileCount: entries.length,
    entries,
  };
  const digest = sha256Hex(
    canonicalJson({
      schema: body.schema,
      algorithm: body.algorithm,
      normalization: body.normalization,
      patterns: body.patterns,
      entries,
    }),
  );
  return { ...body, digest };
}
