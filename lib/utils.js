/**
 * Parses a comma-separated list of `graph=scope` pairs.
 *
 * @returns {Array} Objects with a .graph and a .scope IRI.
 * @throws {Error} If an entry is not written as graph=scope.
 */
function parseGraphScopes (value) {
  return (value || '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length)
    .map((entry) => {
      const [graph, scope, ...rest] = entry.split('=').map((part) => part.trim());
      if (!graph || !scope || rest.length) {
        throw new Error(`Not written as graph=scope: ${JSON.stringify(entry)}`);
      }
      return { graph, scope };
    });
}

export {
  parseGraphScopes,
};
