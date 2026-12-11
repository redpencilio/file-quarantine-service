import { existsSync } from 'node:fs';
import { copyFile, mkdir, rename } from 'node:fs/promises';
import path from 'node:path';
import {
  CUSTOM_PLACEHOLDER_PATH,
  GRAPH_SCOPES,
  PLACEHOLDER_PATH,
  QUARANTINE_PATH,
  STORAGE_PATH,
} from '../config';
import { findFilesToQuarantine, markAsQuarantined } from './queries';

const FALLBACK_PLACEHOLDER = 'placeholder.txt';

/**
 * Translates the IRI of a physical file (share://...) to its path on disk.
 */
function physicalFileToPath (physicalFileUri) {
  return physicalFileUri.replace('share://', `${STORAGE_PATH}/`);
}

/**
 * Path in the quarantine folder of a file in the storage folder: the same
 * subfolder and file name, so two files never end up at the same path.
 */
function quarantinedPathOf (filePath) {
  return path.join(QUARANTINE_PATH, path.relative(STORAGE_PATH, filePath));
}

/**
 * Finds the placeholder file to put in place of a quarantined file:
 * `placeholder.<extension>` if there is one for the extension of the file,
 * the plain text placeholder otherwise. Your own placeholders, mounted in
 * /placeholders, go before the ones of this service.
 */
function findPlaceholder (filePath) {
  const extension = path.extname(filePath).toLowerCase();
  const names = extension.length > 1
    ? [`placeholder${extension}`, FALLBACK_PLACEHOLDER]
    : [FALLBACK_PLACEHOLDER];
  for (const name of names) {
    for (const folder of [CUSTOM_PLACEHOLDER_PATH, PLACEHOLDER_PATH]) {
      const placeholder = path.join(folder, name);
      if (existsSync(placeholder)) {
        return placeholder;
      }
    }
  }
  throw new Error(`No placeholder file found for ${filePath}`);
}

/**
 * Moves a file to the quarantine folder and puts a placeholder file at its
 * original path.
 *
 * Safe to call more than once for the same file. If the quarantine folder
 * already holds the file, it was moved by an earlier call and what is at the
 * original path is the placeholder: nothing is done, so the placeholder can
 * never replace the malicious file in quarantine.
 *
 * @returns {Object} Properties:
 *          .quarantinedFilePath - Where the original file is kept.
 *          .placeholder - The placeholder that was put in place, if any.
 *          .alreadyQuarantined - True if an earlier call did the work.
 */
async function quarantineFile (filePath) {
  const quarantinedFilePath = quarantinedPathOf(filePath);
  if (existsSync(quarantinedFilePath)) {
    return { quarantinedFilePath, placeholder: null, alreadyQuarantined: true };
  }

  const placeholder = findPlaceholder(filePath);
  await mkdir(path.dirname(quarantinedFilePath), { recursive: true });
  await rename(filePath, quarantinedFilePath);
  await copyFile(placeholder, filePath);

  return { quarantinedFilePath, placeholder, alreadyQuarantined: false };
}

/**
 * Quarantines the files that have a malicious malware-analysis and are not
 * quarantined yet.
 *
 * @param {Array} [analysesPerScope] - One { scope, analysisUris } per scope
 *        to look with: only these malware-analyses are considered. If
 *        omitted, all malware-analyses are considered, with every scope.
 * @returns {Object} Number of files that were .quarantined, that turned out
 *          to be .alreadyQuarantined, and that .failed.
 */
async function quarantineMaliciousFiles (analysesPerScope = GRAPH_SCOPES.map(({ scope }) => ({ scope }))) {
  const counts = { quarantined: 0, alreadyQuarantined: 0, failed: 0 };
  // One round per scope, so per graph.
  for (const { scope, analysisUris } of analysesPerScope) {
    const files = await findFilesToQuarantine({ scope, analysisUris });
    for (const { file, physicalFile } of files) {
      try {
        const filePath = physicalFileToPath(physicalFile);
        const result = await quarantineFile(filePath);
        await markAsQuarantined(physicalFile, new Date(), scope);
        if (result.alreadyQuarantined) {
          console.log(`<${file}> was already in quarantine at ${result.quarantinedFilePath}`);
          counts.alreadyQuarantined++;
        } else {
          console.log(`Quarantined <${file}>: moved ${filePath} to ${result.quarantinedFilePath}, replaced by ${result.placeholder}`);
          counts.quarantined++;
        }
      } catch (e) {
        console.error(`Failed to quarantine <${file}> (${physicalFile}):`);
        console.error(e);
        counts.failed++;
      }
    }
  }
  return counts;
}

export {
  physicalFileToPath,
  quarantinedPathOf,
  findPlaceholder,
  quarantineFile,
  quarantineMaliciousFiles,
};
