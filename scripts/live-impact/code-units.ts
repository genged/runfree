// Splits a source file into units of behavior: every function, and every
// top-level binding or statement. A live test depends on the functions it ran
// and on the bindings those functions name, so a unit whose hash is unchanged
// cannot change that test's result.
//
// Units are read from the file's JavaScript without types and comments, so an
// edit to either changes no unit. A function's hash covers its own text with
// nested functions blanked (they are units of their own) and the module each
// imported name it uses comes from.

import crypto from "node:crypto";
import path from "node:path";

import ts from "typescript";

export type CodeUnit = Readonly<{
  /** `<file>/<path of names>` for a function, `<file>#<name>` for a binding. */
  id: string;
  hash: string;
  kind: "function" | "binding" | "effect";
  /** Names other units may use to reach a binding. */
  declares: readonly string[];
  /** The names the unit's own text uses, each with the file that would declare it. */
  uses: readonly NameUse[];
}>;

/** `*` for a whole module: a namespace or dynamic import. */
export type NameUse = Readonly<{ file: string; name: string }>;

type FunctionWithBody = ts.FunctionLikeDeclaration & { body: ts.Node };

const hash = (text: string): string => crypto.createHash("sha256").update(text).digest("hex").slice(0, 16);

const isFunctionWithBody = (node: ts.Node): node is FunctionWithBody => (
  ts.isFunctionLike(node) && (node as ts.FunctionLikeDeclaration).body !== undefined
);

/** The file's JavaScript without types or comments: what both hashing and marking read. */
export function canonicalJavaScript(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, removeComments: true, verbatimModuleSyntax: true },
  }).outputText;
}

const PACKAGE_SOURCES: ReadonlyArray<readonly [prefix: string, dir: string]> = [
  ["@runfree/runtime-contracts/", "packages/runtime-contracts/src/"],
  ["@runfree/proxy/", "packages/proxy/src/"],
];

/** The checkout file an import names, or undefined for a dependency or a Node module. */
export function resolveProductImport(file: string, target: string): string | undefined {
  if (target.startsWith(".")) return path.posix.normalize(path.posix.join(path.posix.dirname(file), target));
  const source = PACKAGE_SOURCES.find(([prefix]) => target.startsWith(prefix));
  return source && `${source[1]}${target.slice(source[0].length)}.ts`;
}

/** Whether an identifier only names a member (`a.name`, `{ name: 1 }`), never a binding. */
function isPropertyName(node: ts.Identifier): boolean {
  const { parent } = node;
  return (ts.isPropertyAccessExpression(parent) && parent.name === node)
    || ((ts.isPropertyAssignment(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyDeclaration(parent)
      || ts.isGetAccessorDeclaration(parent) || ts.isSetAccessorDeclaration(parent)) && parent.name === node);
}

function functionName(node: ts.Node, sf: ts.SourceFile): string {
  const own = (node as { name?: ts.Node }).name;
  if (own) return own.getText(sf);
  if (ts.isConstructorDeclaration(node)) return "constructor";
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) return parent.name.getText(sf);
  if (ts.isCallExpression(parent)) return `${parent.expression.getText(sf).split(".").pop()?.replace(/\s+/gu, "").slice(0, 40)}()`;
  return "function";
}

/** Visits every function with a stable id: the names around it, counted where they repeat. */
function visitFunctions(sf: ts.SourceFile, visit: (node: FunctionWithBody, id: string) => void): void {
  const walk = (node: ts.Node, at: string, counts: Map<string, number>): void => {
    if (isFunctionWithBody(node)) {
      const base = `${at}/${functionName(node, sf)}`;
      const seen = counts.get(base) ?? 0;
      counts.set(base, seen + 1);
      const id = seen === 0 ? base : `${base}~${seen}`;
      visit(node, id);
      const inner = new Map<string, number>();
      ts.forEachChild(node, (child) => walk(child, id, inner));
      return;
    }
    const inside = ts.isClassLike(node) ? `${at}/${node.name?.text ?? "class"}` : at;
    ts.forEachChild(node, (child) => walk(child, inside, counts));
  };
  walk(sf, sf.fileName, new Map());
}

function parse(file: string, javaScript: string): ts.SourceFile {
  return ts.createSourceFile(file, javaScript, ts.ScriptTarget.ESNext, true, ts.ScriptKind.JS);
}

/** `local name -> "imported name from module"` for every import of the file. */
function importsOf(sf: ts.SourceFile): Map<string, Readonly<{ name: string; from: string }>> {
  const imports = new Map<string, Readonly<{ name: string; from: string }>>();
  for (const statement of sf.statements) {
    if (!ts.isImportDeclaration(statement) || !statement.importClause) continue;
    const from = (statement.moduleSpecifier as ts.StringLiteral).text;
    const { name, namedBindings } = statement.importClause;
    if (name) imports.set(name.text, { name: "default", from });
    if (namedBindings && ts.isNamespaceImport(namedBindings)) imports.set(namedBindings.name.text, { name: "*", from });
    if (namedBindings && ts.isNamedImports(namedBindings)) {
      for (const element of namedBindings.elements) imports.set(element.name.text, { name: (element.propertyName ?? element.name).text, from });
    }
  }
  return imports;
}

export function codeUnits(file: string, source: string): readonly CodeUnit[] {
  const javaScript = canonicalJavaScript(source);
  const sf = parse(file, javaScript);
  const imports = importsOf(sf);
  const units: CodeUnit[] = [];

  const unit = (id: string, kind: CodeUnit["kind"], node: ts.Node, declares: readonly string[]): void => {
    let text = "";
    let from = node.getStart(sf);
    const names = new Set<string>();
    const collect = (child: ts.Node): void => {
      if (child !== node && isFunctionWithBody(child)) {
        text += `${javaScript.slice(from, child.body.getStart(sf))}{}`;
        from = child.body.end;
        return;
      }
      ts.forEachChild(child, collect);
    };
    collect(node);
    text += javaScript.slice(from, node.end);
    // A nested function's names are its own unit's: they count when it runs.
    const uses = new Map<string, NameUse>();
    const use = (from: string, name: string): void => { uses.set(`${name}@${from}`, { file: from, name }); };
    const visit = (child: ts.Node): void => {
      if (ts.isIdentifier(child) && !isPropertyName(child)) {
        const imported = imports.get(child.text);
        if (!imported) use(file, child.text);
        else {
          names.add(child.text);
          const target = resolveProductImport(file, imported.from);
          if (target) use(target, imported.name);
        }
      } else if (ts.isCallExpression(child) && child.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const target = child.arguments[0] && ts.isStringLiteral(child.arguments[0]) ? resolveProductImport(file, child.arguments[0].text) : undefined;
        if (target) use(target, "*");
      }
      if (child !== node && isFunctionWithBody(child)) return;
      ts.forEachChild(child, visit);
    };
    visit(node);
    if (ts.isExportDeclaration(node) && node.moduleSpecifier) {
      const target = resolveProductImport(file, (node.moduleSpecifier as ts.StringLiteral).text);
      const clause = node.exportClause;
      // `export *` runs on load, so every record holds it, and with it the
      // whole module it passes on.
      const names = clause && ts.isNamedExports(clause) ? clause.elements.map((element) => (element.propertyName ?? element.name).text) : ["*"];
      if (target) for (const name of names) use(target, name);
    }
    const origins = [...names].sort().map((name) => {
      const imported = imports.get(name) as Readonly<{ name: string; from: string }>;
      return `${name}=${imported.name}@${imported.from}`;
    });
    units.push({ id, kind, hash: hash(`${text}\n${origins.join("\n")}`), declares, uses: [...uses.values()] });
  };

  visitFunctions(sf, (node, id) => unit(id, "function", node, []));

  const boundNames = (name: ts.BindingName): string[] => (
    ts.isIdentifier(name) ? [name.text] : name.elements.flatMap((element) => ts.isOmittedExpression(element) ? [] : boundNames(element.name))
  );
  let effects = 0;
  for (const statement of sf.statements) {
    if (ts.isImportDeclaration(statement) && statement.importClause) continue;
    if (ts.isFunctionDeclaration(statement)) continue;
    let declares: string[] = [];
    if (ts.isVariableStatement(statement)) declares = statement.declarationList.declarations.flatMap((declaration) => boundNames(declaration.name));
    else if (ts.isClassDeclaration(statement)) declares = [statement.name?.text ?? "default"];
    else if (ts.isExportAssignment(statement)) declares = ["default"];
    else if (ts.isExportDeclaration(statement) && statement.exportClause) {
      if (ts.isNamespaceExport(statement.exportClause)) declares = [statement.exportClause.name.text];
      else declares = statement.exportClause.elements.flatMap((element) => [element.name.text, (element.propertyName ?? element.name).text]);
      if (declares.length === 0) continue;
    }
    if (declares.length > 0) unit(`${file}#${declares.join(",")}`, "binding", statement, declares);
    // A statement that runs on load, a bare import, or `export *`: it can
    // affect anything that loads the module.
    else {
      unit(`${file}#statement-${effects}`, "effect", statement, []);
      effects += 1;
    }
  }
  return units;
}

/**
 * The file's JavaScript with a call to `__liveMark(<number>)` first in every
 * function. `numberOf` returns the number of a function's unit id.
 */
export function markFunctions(file: string, source: string, markModule: string, numberOf: (id: string) => number): string {
  const javaScript = canonicalJavaScript(source);
  const sf = parse(file, javaScript);
  const edits: Array<Readonly<{ at: number; text: string }>> = [];
  visitFunctions(sf, (node, id) => {
    const call = `__liveMark(${numberOf(id)})`;
    if (ts.isBlock(node.body)) {
      let at = node.body.getStart(sf) + 1;
      for (const statement of node.body.statements) {
        if (!ts.isExpressionStatement(statement) || !ts.isStringLiteral(statement.expression)) break;
        at = statement.end;
      }
      edits.push({ at, text: `;${call};` });
    } else {
      edits.push({ at: node.body.getStart(sf), text: `(${call},(` }, { at: node.body.end, text: "))" });
    }
  });
  const from = javaScript.startsWith("#!") ? javaScript.indexOf("\n") + 1 : 0;
  let marked = "";
  let at = from;
  // Stable: edits at one position keep their order, outermost first.
  for (const edit of edits.map((value, order) => ({ ...value, order })).sort((left, right) => left.at - right.at || left.order - right.order)) {
    marked += javaScript.slice(at, edit.at) + edit.text;
    at = edit.at;
  }
  return `import { __liveMark } from ${JSON.stringify(markModule)};\n${marked}${javaScript.slice(at)}`;
}
