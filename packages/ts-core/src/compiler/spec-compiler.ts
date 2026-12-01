import crypto from "node:crypto";
import YAML from "yaml";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type {
  CompiledAction,
  CompiledEntity,
  CompiledMcpTool,
  CompiledRoute,
  CompiledTwinManifest,
  McpToolDefinition,
} from "../types.js";

function sanitizeTwinName(name: string): string {
  const cleaned = name.toLowerCase().replace(/[^a-z0-9_-]/g, "_").replace(/^[^a-z]+/, "");
  if (!cleaned) {
    throw new Error(`Invalid twin name "${name}". Must start with a letter and use [a-z0-9_-].`);
  }
  return cleaned;
}

function resolveSchemaRef(
  doc: Record<string, unknown>,
  schema: Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (!schema || typeof schema !== "object") {
    return { type: "object", properties: {} };
  }
  if (typeof schema.$ref === "string" && schema.$ref.startsWith("#/")) {
    const parts = schema.$ref.slice(2).split("/");
    let cur: unknown = doc;
    for (const p of parts) {
      if (cur && typeof cur === "object") {
        cur = (cur as Record<string, unknown>)[p];
      } else {
        cur = undefined;
      }
    }
    if (cur && typeof cur === "object") {
      return resolveSchemaRef(doc, cur as Record<string, unknown>);
    }
  }
  if (Array.isArray(schema.allOf)) {
    const mergedProps: Record<string, unknown> = {};
    const mergedReq = new Set<string>();
    for (const sub of schema.allOf) {
      const resolved = resolveSchemaRef(doc, sub as Record<string, unknown>);
      if (resolved.properties && typeof resolved.properties === "object") {
        Object.assign(mergedProps, resolved.properties);
      }
      if (Array.isArray(resolved.required)) {
        for (const r of resolved.required) mergedReq.add(String(r));
      }
    }
    return {
      type: "object",
      properties: mergedProps,
      ...(mergedReq.size > 0 ? { required: Array.from(mergedReq) } : {}),
    };
  }
  return schema;
}

function inferEntityFromPath(rawPath: string): {
  entity: string;
  normalizedPath: string;
  idParam?: string;
} {
  const segments = rawPath.split("/").filter(Boolean);
  let entity = "items";
  let idParam: string | undefined;
  const normSegments: string[] = [];

  for (const seg of segments) {
    const braceMatch = seg.match(/^\{(.+)\}$/);
    const colonMatch = seg.match(/^:(.+)$/);
    if (braceMatch) {
      idParam = braceMatch[1];
      normSegments.push(`:${braceMatch[1]}`);
    } else if (colonMatch) {
      idParam = colonMatch[1];
      normSegments.push(`:${colonMatch[1]}`);
    } else {
      entity = seg.toLowerCase().replace(/[^a-z0-9_-]/g, "_");
      normSegments.push(seg);
    }
  }

  return {
    entity,
    normalizedPath: `/${normSegments.join("/")}`,
    idParam,
  };
}

function inferAction(method: string, hasIdParam: boolean): CompiledAction {
  const m = method.toUpperCase();
  if (m === "GET") return hasIdParam ? "get" : "list";
  if (m === "POST") return "create";
  if (m === "PUT" || m === "PATCH") return "update";
  if (m === "DELETE") return "delete";
  return "list";
}

function inferActionFromToolName(name: string): { action: CompiledAction; entity: string } {
  const lower = name.toLowerCase();
  if (/^(list|get_all|search|find|query)/.test(lower)) {
    const entity = lower.replace(/^(list|get_all|search|find|query)[_-]?/, "") || "records";
    return { action: "list", entity };
  }
  if (/^(create|add|new|insert|post)/.test(lower)) {
    const entity = lower.replace(/^(create|add|new|insert|post)[_-]?/, "") || "records";
    return { action: "create", entity };
  }
  if (/^(update|edit|patch|put|modify)/.test(lower)) {
    const entity = lower.replace(/^(update|edit|patch|put|modify)[_-]?/, "") || "records";
    return { action: "update", entity };
  }
  if (/^(delete|remove|destroy)/.test(lower)) {
    const entity = lower.replace(/^(delete|remove|destroy)[_-]?/, "") || "records";
    return { action: "delete", entity };
  }
  if (/^(get|read|fetch|show)/.test(lower)) {
    const entity = lower.replace(/^(get|read|fetch|show)[_-]?/, "") || "records";
    return { action: "get", entity };
  }
  return { action: "create", entity: lower || "records" };
}

export class SpecCompiler {
  private manifests = new Map<string, CompiledTwinManifest>();

  constructor(private readonly store: SqliteStore) {
    for (const manifest of this.store.loadCompiledTwins()) {
      this.manifests.set(manifest.name, manifest);
    }
  }

  public listManifests(): CompiledTwinManifest[] {
    return Array.from(this.manifests.values()).sort((a, b) => a.name.localeCompare(b.name));
  }

  public getManifest(name: string): CompiledTwinManifest | undefined {
    return this.manifests.get(name);
  }

  public compile(params: {
    name: string;
    format?: "openapi" | "mcp";
    spec: string | Record<string, unknown>;
  }): CompiledTwinManifest {
    const twinName = sanitizeTwinName(params.name);
    const doc =
      typeof params.spec === "string"
        ? (YAML.parse(params.spec) as Record<string, unknown>)
        : params.spec;

    if (!doc || typeof doc !== "object") {
      throw new Error("Invalid spec payload: expected OpenAPI YAML/JSON or MCP tool manifest JSON.");
    }

    const format: "openapi" | "mcp" =
      params.format ?? (doc.openapi || doc.paths ? "openapi" : "mcp");

    const manifest =
      format === "openapi"
        ? this.compileOpenApi(twinName, doc)
        : this.compileMcpManifest(twinName, doc);

    this.manifests.set(twinName, manifest);
    this.store.saveCompiledTwin(manifest);
    return manifest;
  }

  private compileOpenApi(twinName: string, doc: Record<string, unknown>): CompiledTwinManifest {
    const info = (doc.info as Record<string, unknown>) ?? {};
    const paths = (doc.paths as Record<string, Record<string, unknown>>) ?? {};
    const routes: CompiledRoute[] = [];
    const mcpTools: CompiledMcpTool[] = [];
    const entityMap = new Map<string, CompiledEntity>();

    const allowedMethods = new Set(["get", "post", "put", "patch", "delete"]);

    for (const [rawPath, pathItem] of Object.entries(paths)) {
      if (!pathItem || typeof pathItem !== "object") continue;
      const { entity, normalizedPath, idParam } = inferEntityFromPath(rawPath);
      if (!entityMap.has(entity)) {
        entityMap.set(entity, { name: entity, idField: idParam ?? "id" });
      }

      for (const [methodKey, opVal] of Object.entries(pathItem)) {
        const lowerMethod = methodKey.toLowerCase();
        if (!allowedMethods.has(lowerMethod)) continue;
        if (!opVal || typeof opVal !== "object") continue;
        const op = opVal as Record<string, unknown>;

        const upperMethod = lowerMethod.toUpperCase() as CompiledRoute["method"];
        const action = inferAction(upperMethod, Boolean(idParam));
        const operationId =
          typeof op.operationId === "string" && op.operationId.trim()
            ? op.operationId.trim()
            : `${action}_${entity}`;
        const summary = typeof op.summary === "string" ? op.summary : `${upperMethod} ${normalizedPath}`;

        routes.push({
          method: upperMethod,
          path: normalizedPath,
          entity,
          action,
          operationId,
          summary,
          idParam,
        });

        // Build inputSchema for MCP tool
        const properties: Record<string, unknown> = {};
        const required = new Set<string>();

        if (idParam) {
          properties[idParam] = { type: "string", description: `Path parameter ${idParam}` };
          required.add(idParam);
        }

        const requestBody = op.requestBody as Record<string, unknown> | undefined;
        const content = requestBody?.content as Record<string, Record<string, unknown>> | undefined;
        const jsonMedia = content?.["application/json"];
        if (jsonMedia?.schema) {
          const resolved = resolveSchemaRef(doc, jsonMedia.schema as Record<string, unknown>);
          if (resolved.properties && typeof resolved.properties === "object") {
            Object.assign(properties, resolved.properties);
            const ent = entityMap.get(entity);
            if (ent) {
              ent.fields = { ...(ent.fields ?? {}), ...(resolved.properties as Record<string, unknown>) };
            }
          }
          if (Array.isArray(resolved.required) && action === "create") {
            for (const r of resolved.required) required.add(String(r));
          }
        }

        mcpTools.push({
          name: `${twinName}_${operationId}`,
          description: summary,
          entity,
          action,
          inputSchema: {
            type: "object",
            properties,
            ...(required.size > 0 ? { required: Array.from(required) } : {}),
          },
        });
      }
    }

    return {
      name: twinName,
      title: typeof info.title === "string" ? info.title : twinName,
      version: typeof info.version === "string" ? info.version : "1.0.0",
      sourceFormat: "openapi",
      createdAt: new Date().toISOString(),
      entities: Array.from(entityMap.values()),
      routes,
      mcpTools,
    };
  }

  private compileMcpManifest(twinName: string, doc: Record<string, unknown>): CompiledTwinManifest {
    const toolsRaw = Array.isArray(doc.tools)
      ? (doc.tools as Array<Record<string, unknown>>)
      : Array.isArray(doc.mcpTools)
        ? (doc.mcpTools as Array<Record<string, unknown>>)
        : [];

    const routes: CompiledRoute[] = [];
    const mcpTools: CompiledMcpTool[] = [];
    const entityMap = new Map<string, CompiledEntity>();
    const seenRouteKeys = new Set<string>();

    for (const t of toolsRaw) {
      const rawOpName = String(t.name ?? "operation").trim();
      const strippedOp = rawOpName.startsWith(`${twinName}_`)
        ? rawOpName.slice(twinName.length + 1)
        : rawOpName;
      const inferred = inferActionFromToolName(strippedOp);
      const entity = typeof t.entity === "string" ? t.entity : inferred.entity;
      const action = (typeof t.action === "string" ? t.action : inferred.action) as CompiledAction;

      if (!entityMap.has(entity)) {
        entityMap.set(entity, { name: entity, idField: "id" });
      }

      const fullToolName = rawOpName.startsWith(`${twinName}_`) ? rawOpName : `${twinName}_${rawOpName}`;
      mcpTools.push({
        name: fullToolName,
        description: String(t.description ?? `Execute ${fullToolName}`),
        entity,
        action,
        inputSchema:
          t.inputSchema && typeof t.inputSchema === "object"
            ? (t.inputSchema as Record<string, unknown>)
            : { type: "object", properties: {} },
      });

      const methodMap: Record<CompiledAction, CompiledRoute["method"]> = {
        list: "GET",
        get: "GET",
        create: "POST",
        update: "PATCH",
        delete: "DELETE",
      };
      const isItem = action === "get" || action === "update" || action === "delete";
      const routePath = isItem ? `/${entity}/:id` : `/${entity}`;
      const method = methodMap[action];
      const rKey = `${method} ${routePath}`;
      if (!seenRouteKeys.has(rKey)) {
        seenRouteKeys.add(rKey);
        routes.push({
          method,
          path: routePath,
          entity,
          action,
          operationId: strippedOp,
          summary: String(t.description ?? `${method} ${routePath}`),
          ...(isItem ? { idParam: "id" } : {}),
        });
      }
    }

    return {
      name: twinName,
      title: typeof doc.title === "string" ? doc.title : twinName,
      version: typeof doc.version === "string" ? doc.version : "1.0.0",
      sourceFormat: "mcp",
      createdAt: new Date().toISOString(),
      entities: Array.from(entityMap.values()),
      routes,
      mcpTools,
    };
  }

  public getAllMcpTools(): McpToolDefinition[] {
    const out: McpToolDefinition[] = [];
    for (const manifest of this.manifests.values()) {
      for (const t of manifest.mcpTools) {
        out.push({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        });
      }
    }
    return out;
  }

  public findMcpTool(toolName: string): { manifest: CompiledTwinManifest; tool: CompiledMcpTool } | null {
    for (const manifest of this.manifests.values()) {
      const tool = manifest.mcpTools.find((t) => t.name === toolName);
      if (tool) return { manifest, tool };
    }
    return null;
  }

  public executeMcpTool(
    toolName: string,
    args: Record<string, unknown>,
  ): { status: number; body: unknown; twin: string } | null {
    const found = this.findMcpTool(toolName);
    if (!found) return null;
    const { manifest, tool } = found;
    return {
      ...this.executeCrud(manifest.name, tool.entity, tool.action, args),
      twin: manifest.name,
    };
  }

  public matchHttpRoute(
    twinName: string,
    method: string,
    subPath: string,
  ): { manifest: CompiledTwinManifest; route: CompiledRoute; params: Record<string, string> } | null {
    const manifest = this.manifests.get(twinName);
    if (!manifest) return null;

    const normalizedSub = subPath.startsWith("/") ? subPath : `/${subPath}`;
    const reqSegs = normalizedSub.split("/").filter(Boolean);

    for (const route of manifest.routes) {
      if (route.method !== method.toUpperCase()) continue;
      const routeSegs = route.path.split("/").filter(Boolean);
      if (routeSegs.length !== reqSegs.length) continue;

      const params: Record<string, string> = {};
      let ok = true;
      for (let i = 0; i < routeSegs.length; i++) {
        if (routeSegs[i].startsWith(":")) {
          params[routeSegs[i].slice(1)] = decodeURIComponent(reqSegs[i]);
        } else if (routeSegs[i] !== reqSegs[i]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        return { manifest, route, params };
      }
    }
    return null;
  }

  public executeCrud(
    twinName: string,
    entity: string,
    action: CompiledAction,
    input: Record<string, unknown>,
    idParam = "id",
  ): { status: number; body: unknown } {
    switch (action) {
      case "list": {
        const rows = this.store.listCustomRecords(twinName, entity);
        return { status: 200, body: rows };
      }
      case "get": {
        const id = String(input[idParam] ?? input.id ?? "");
        const rec = this.store.getCustomRecord(twinName, entity, id);
        if (!rec) {
          return { status: 404, body: { error: `${entity} '${id}' not found` } };
        }
        return { status: 200, body: rec };
      }
      case "create": {
        const id = String(
          input.id ?? `${entity.slice(0, 3)}_${crypto.randomBytes(4).toString("hex")}`,
        );
        const created = this.store.upsertCustomRecord(twinName, entity, id, input);
        return { status: 201, body: created };
      }
      case "update": {
        const id = String(input[idParam] ?? input.id ?? "");
        const existing = this.store.getCustomRecord(twinName, entity, id);
        if (!existing) {
          return { status: 404, body: { error: `${entity} '${id}' not found` } };
        }
        const updated = this.store.upsertCustomRecord(twinName, entity, id, input);
        return { status: 200, body: updated };
      }
      case "delete": {
        const id = String(input[idParam] ?? input.id ?? "");
        const deleted = this.store.deleteCustomRecord(twinName, entity, id);
        if (!deleted) {
          return { status: 404, body: { error: `${entity} '${id}' not found` } };
        }
        return { status: 200, body: { deleted: true, id } };
      }
    }
  }
}
