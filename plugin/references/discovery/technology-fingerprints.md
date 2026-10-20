# Technology Fingerprints

Detection patterns for the component and technology inventory (OUT-10). Work
manifest-first: manifests and IaC give you the stack cheaply and reliably, before
any source traversal.

Code and IaC are authoritative over documentation. Where they disagree, log the
drift as a finding (see `references/evidence-rules.md`).

## Stage 1 — manifests and lockfiles

Glob these first. Each hit is a service or module boundary; group by parent
directory to count distinct services for the OUT-16 triage.

| Ecosystem | Manifest globs | Lockfile |
|---|---|---|
| Node / TS | `**/package.json` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| .NET | `**/*.csproj`, `**/*.fsproj`, `**/*.sln`, `**/Directory.Packages.props` | `packages.lock.json` |
| Python | `**/requirements*.txt`, `**/pyproject.toml`, `**/setup.py`, `**/Pipfile` | `poetry.lock`, `Pipfile.lock`, `uv.lock` |
| Java / Kotlin | `**/pom.xml`, `**/build.gradle`, `**/build.gradle.kts` | `gradle.lockfile` |
| Go | `**/go.mod` | `go.sum` |
| Rust | `**/Cargo.toml` | `Cargo.lock` |
| PHP | `**/composer.json` | `composer.lock` |
| Ruby | `**/Gemfile` | `Gemfile.lock` |

A missing lockfile, or a lockfile not enforced in CI, is an `A03:2025` Software
Supply Chain Failures finding.

## Stage 2 — infrastructure and deployment

| Technology | Globs |
|---|---|
| Terraform | `**/*.tf`, `**/*.tfvars`, `**/.terraform.lock.hcl` |
| Bicep / ARM | `**/*.bicep`, `**/azuredeploy*.json` |
| CloudFormation | `**/*template*.y*ml`, `**/cdk.json` |
| Pulumi | `**/Pulumi.y*ml` |
| Containers | `**/Dockerfile*`, `**/*.dockerfile`, `**/.dockerignore` |
| Compose | `**/docker-compose*.y*ml`, `**/compose*.y*ml` |
| Kubernetes | `**/*.y*ml` containing `kind:`, `**/kustomization.y*ml`, `**/Chart.yaml`, `**/values*.y*ml` |
| Serverless | `**/serverless.y*ml`, `**/host.json`, `**/function.json`, `**/template.y*ml` |
| CI/CD | `.github/workflows/*.y*ml`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.y*ml`, `**/Jenkinsfile`, `**/.circleci/config.yml`, `**/bitbucket-pipelines.yml` |
| DB migrations | `**/migrations/**`, `**/db/**/*.sql`, `**/*.up.sql`, `**/grate/**`, `**/flyway*`, `**/liquibase*` |

## Stage 3 — runtime technology: method, then illustrative patterns

Run against source directories. Start from `repo-facts.json` (secret candidates,
package-source credentials, unpinned dependencies, IaC exposure keys, runtime
security settings, API contracts, high-risk code patterns, MFE/shared runtime, and
large/binary files). Use these as the seed evidence set, then widen the search:
read at least one representative file per high-count category from the index and
look for custom patterns not already captured. Each pattern maps evidence to a
stack component. A broad sweep before structured output reduces missed anomalies.

### Method: locating routes, auth, and data access in any framework

Stage 1's manifest fingerprint already names the framework family before any
grep runs — a `pom.xml` dependency, a `package.json` dependency, or a
`requirements.txt` line is stronger evidence than a source-code pattern, because
it cannot be defeated by an unfamiliar coding style. The pattern tables below are
a shortcut for frameworks this reference already knows; the method here is what
to apply when the framework is not in those tables, or when a table entry needs
verifying rather than assuming.

1. **Identify the framework from the manifest, not the grep.** The dependency
   name in `package.json`/`requirements.txt`/`pom.xml`/`*.csproj`/`go.mod`/etc.
   (Stage 1) tells you the framework family before a single source file is read.
   Treat a grep hit with no corresponding manifest dependency as weak evidence —
   it may be a comment, a string literal, or a vendored copy.

2. **Locate route/endpoint definitions.** Every framework uses one of three
   conventions; state which one applies and cite the evidence:
   - **Decorator/annotation-based** — a decorator or attribute on a
     method or class declares the route (`@GetMapping`, `@app.route`,
     `[HttpGet]`, `@Get()`). The route table is scattered across every file
     that defines a handler.
   - **Convention/file-system-based** — the file's path in a directory tree
     *is* the route (Next.js `pages/`/`app/`, similar conventions in other
     meta-frameworks). The route table is the directory listing, not a grep
     hit.
   - **Explicit registration** — a central file calls a registration function
     (`router.get(...)`, `app.MapGet(...)`, `mux.HandleFunc(...)`). The route
     table is that one file (or the files it imports), and it is the easiest
     of the three to enumerate exhaustively.

   If the framework is not one already recognised from Stage 1, say which of
   the three conventions its documentation or manifest indicates before
   attempting to enumerate routes, and cite that evidence (a routing library
   dependency, a documented convention, a scaffold-generated file layout).

3. **Locate authentication/authorisation enforcement points.** A library import
   is necessary but not sufficient evidence — it shows the capability exists,
   not that it is wired in. The evidence needed is an enforcement point sitting
   between the route definition and the handler body: a middleware chain
   (`app.use(authMiddleware)`), a decorator/attribute on the route
   (`[Authorize]`, `@PreAuthorize`), or a central filter/interceptor
   registration (a servlet filter chain, an ASP.NET middleware pipeline entry,
   a NestJS guard registered globally or per-module). Cite the specific line
   where that wiring happens, not just the line where the library is imported.

4. **Locate data-access boundaries.** This is where the tenant-predicate and
   injection-defect classes are evaluated later, in the Threat Model step, so
   the evidence must point at the actual query construction site — an
   ORM/query-builder call (`.findMany(`, `session.query(`), a raw driver call
   (`cursor.execute(`, `db.Query(`), or a repository/DAO method — not merely
   "an ORM is used" as a general statement about the stack.

5. **When extraction fails or is partial, say so and record why.** A framework
   using an unfamiliar routing convention, minified or generated code, or a
   language where this reviewer has weak static-analysis support (for example,
   dynamically generated routes in a scripting language, built at runtime from
   a table or config file rather than from source that can be read statically)
   are all legitimate reasons for a `partial` or `failed` result. The report
   must say which reason applies for each affected language rather than
   silently omitting it from route/auth coverage — see the `language_coverage[]`
   field in the discovery manifest output contract
   (`agents/discovery-subagent.md`), which is where this is recorded.

### Illustrative framework-specific patterns

The tables below are illustrative examples for common frameworks, not an
exhaustive list. When a framework is not in this list, apply the method above
directly to its manifest and source structure rather than treating the absence
of a matching pattern as "nothing found".

#### Web and API frameworks

| Grep pattern | Indicates |
|---|---|
| `from ['\"]express['\"]\|require\(['\"]express['\"]\)` | Express |
| `@nestjs/(common\|core)` | NestJS |
| `next/(server\|navigation)\|from ['\"]next` | Next.js |
| `from ['\"]react['\"]\|react-dom` | React |
| `createApp\|from ['\"]vue['\"]` | Vue |
| `@angular/core` | Angular |
| `FastAPI\(\|from fastapi` | FastAPI |
| `Flask\(__name__\)\|from flask` | Flask |
| `django\.\|DJANGO_SETTINGS_MODULE` | Django |
| `AddControllers\|MapControllers\|WebApplication\.Create` | ASP.NET Core |
| `@RestController\|@SpringBootApplication` | Spring Boot |
| `gin\.New\|gin\.Default\|net/http` | Go HTTP |
| `graphql\|ApolloServer\|type Query` | GraphQL surface |
| `\.proto$\|grpc\.` | gRPC |

#### Data stores and caches

| Grep pattern | Indicates |
|---|---|
| `postgres\|Npgsql\|pg_\|psycopg` | PostgreSQL |
| `mysql\|mariadb` | MySQL/MariaDB |
| `SqlConnection\|System\.Data\.SqlClient\|Microsoft\.Data\.SqlClient` | SQL Server |
| `mongodb://\|MongoClient\|mongoose` | MongoDB |
| `redis://\|ioredis\|StackExchange\.Redis\|Redis\.` | Redis |
| `DynamoDB\|dynamodb` | DynamoDB |
| `CosmosClient\|cosmos` | Cosmos DB |
| `elasticsearch\|opensearch` | Elastic/OpenSearch |
| `pinecone\|weaviate\|qdrant\|chromadb\|pgvector\|milvus\|FAISS` | **Vector store — triggers LLM09:2026** |
| `BlobServiceClient\|s3\.\|S3Client\|GetObject\|storage\.bucket` | Object storage |

#### ORMs and data access

| Grep pattern | Indicates |
|---|---|
| `prisma\.\|PrismaClient` | Prisma |
| `typeorm\|@Entity\(` | TypeORM |
| `sequelize` | Sequelize |
| `knex\(` | Knex |
| `DbContext\|EntityFramework` | Entity Framework |
| `Dapper\|QueryAsync\|ExecuteAsync` | Dapper |
| `sqlalchemy\|session\.query` | SQLAlchemy |
| `@Repository\|JpaRepository` | Spring Data JPA |
| `gorm\.` | GORM |

Raw-SQL access layers (Dapper, Knex, direct drivers) need closer tenancy review
than ORMs with global filters — see `tenancy-isolation-patterns.md`.

#### Messaging and eventing

| Grep pattern | Indicates |
|---|---|
| `MassTransit\|IConsumer<\|IBus` | MassTransit |
| `amqp://\|RabbitMQ\|IConnectionFactory` | RabbitMQ |
| `KafkaProducer\|kafkajs\|@KafkaListener` | Kafka |
| `ServiceBusClient\|QueueClient` | Azure Service Bus |
| `SQS\|SendMessageCommand` | AWS SQS |
| `SignalR\|HubConnection\|socket\.io\|WebSocket` | Realtime push |
| `EventGrid\|EventHub\|SNS\|PubSub` | Event bus |

#### Authentication and authorisation

| Grep pattern | Indicates |
|---|---|
| `jsonwebtoken\|jwt\.verify\|jwt\.sign\|JwtBearer` | JWT handling |
| `passport\|next-auth\|authjs` | Auth middleware |
| `MSAL\|AzureAD\|EntraID\|@azure/msal` | Microsoft Entra ID |
| `Auth0\|okta\|Cognito\|Keycloak` | External IdP |
| `openid\|oauth2\|oidc` | OIDC/OAuth2 |
| `\[Authorize\]\|@PreAuthorize\|requireAuth\|ensureAuthenticated` | Authorisation attributes |
| `\[AllowAnonymous\]\|permitAll\|@PublicRoute` | **Anonymous access — question every instance** |
| `SAML\|WS-Federation` | Federation |

#### AI/ML and agentic

Presence of any of these triggers the LLM Top 10; the agentic subset triggers the
Agentic Top 10 and MAESTRO.

| Grep pattern | Indicates |
|---|---|
| `openai\|OpenAI(\|AzureOpenAI` | OpenAI / Azure OpenAI |
| `anthropic\|claude` | Anthropic |
| `bedrock\|BedrockRuntime` | AWS Bedrock |
| `vertexai\|aiplatform\|generativeai` | Google Vertex |
| `langchain\|llama_index\|llamaindex\|semantic_kernel\|SemanticKernel` | **Agentic framework** |
| `autogen\|crewai\|langgraph` | **Multi-agent framework** |
| `modelcontextprotocol\|mcp_server\|mcpServers` | **MCP — tool supply chain** |
| `transformers\|torch\|tensorflow\|onnxruntime\|sklearn` | Local model inference |
| `embedding\|embed_query\|text-embedding` | Embeddings |
| `system_prompt\|systemPrompt\|SYSTEM_PROMPT` | **Prompt construction — LLM01/LLM08** |
| `tools=\|tool_choice\|function_call\|register_tool` | **Tool invocation — ASI02/LLM03** |
| `\.invoke\(\|AgentExecutor\|max_iterations` | Agent loop — check for iteration caps |
| `chat_history\|conversation_memory\|ConversationBuffer` | **Persistent memory — ASI06** |

#### Observability

| Grep pattern | Indicates |
|---|---|
| `Serilog\|NLog\|log4net\|winston\|pino\|logrus\|structlog` | Logging framework |
| `OpenTelemetry\|opentelemetry\|Activity\.` | Tracing |
| `ApplicationInsights\|datadog\|newrelic\|sentry` | APM |
| `prometheus\|/metrics` | Metrics |

Absent logging on security-relevant paths is `A09:2025`. Cross-reference whether
logs capture a principal and correlation ID.

## Stage 2a — root build, package-source, and declared-exposure artefacts

These artefacts are easy to miss but frequently carry security intent:

| Artefact | Globs / signals | Why it matters |
|---|---|---|
| Root build property files | `*.Build.props`, `Directory.Packages.props`, `*.sln`, `*.targets` | Central version policy, warning-as-error posture, package source mapping |
| Package-source credential files | `NuGet.config`, `.npmrc`, `pip.conf`, `settings.xml`, `.pypirc` | Where packages are restored from and with what credentials |
| MFE / OC modules | `package.json` with `oc` field/object, `module-federation` references, `oc`/`build:oc`/`publish` scripts, `vite.config.*`/`webpack.config.*` mentioning `module-federation` or `mfeResolve` | Each module is an independently deployable surface with its own trust boundary |
| Shared frontend runtime / common library | `package.json` under `*/_shared/`, `*/shared/`, `*/common/`, `*/core/`, `*/lib/` with `lib/api.*` or `index.*` | Cross-module API, shared auth/entitlement code, shell-to-module broker |
| Root scripts | root `*.sh`, `*.ps1`, `*.bat`, `scripts/**`, `deploy/**` | Imperative deployment and build-time security decisions |
| Declared-exposure docs | `README*.md`, `docs/**/*.md`, `AGENTS*.md`, `SECURITY*.md`, `runbook*`, `adr/**/*.md` | Repository evidence of intended exposure; contradicting code is a drift finding |

Check every one. A repository containing these artefacts but omitting them from the
inventory is a coverage failure.

## Stage 4 — API surface enumeration

Enumerate the actual route table; do not rely on documentation.

| Stack | Pattern |
|---|---|
| Express/Nest | `\.(get\|post\|put\|patch\|delete)\(['\"]`, `@(Get\|Post\|Put\|Patch\|Delete)\(` |
| ASP.NET | `\[Http(Get\|Post\|Put\|Patch\|Delete)\]`, `\[Route\(`, `Map(Get\|Post\|Put\|Delete)\(` |
| Spring | `@(Get\|Post\|Put\|Patch\|Delete)Mapping`, `@RequestMapping` |
| FastAPI/Flask | `@app\.(get\|post\|put\|patch\|delete)`, `@router\.`, `@app\.route` |
| Go | `HandleFunc\(`, `\.(GET\|POST\|PUT\|DELETE)\(` |
| CQRS message-based | `IConsumer<`, `IRequestHandler<`, `ICommand`, `IQuery` — the *message contract* is the API surface, not an HTTP route |

For each endpoint record: path/message, method, authentication requirement,
authorisation check, and whether an object ID comes from the caller. That table
feeds `API1:2023` and `API5:2023` directly.

**Compose routes before you match on them.** Most frameworks split a path across a
class or router prefix and a method segment, so the full path never appears as a
literal in the source:

| Framework | Prefix | Segment |
|---|---|---|
| ASP.NET | `[Route("api/auth")]` on the class | `[HttpPost("token")]` on the method |
| Spring | `@RequestMapping("/api")` | `@PostMapping("/token")` |
| Express/Nest | `app.use("/api", router)`, `@Controller("api")` | `router.post("/token")`, `@Post("token")` |
| FastAPI | `APIRouter(prefix="/api")` | `@router.post("/token")` |
| Flask | `Blueprint(..., url_prefix="/api")` | `@bp.post("/token")` |

Grepping for `/api/auth/token` finds nothing and invites the conclusion that the
endpoint does not exist. Enumerate prefixes and segments separately, then join them.

**Read attributes at class and router level, not only per method.** A class-level
`[AllowAnonymous]`, `@PermitAll`, or router-level middleware bypass applies to every
action inside it. Per-method greps miss it, and it is the cheapest way to find an
entire controller of unauthenticated endpoints.

## Output

Inventory entries must each cite evidence. Group as:

1. **Applications and services** — name, type, language/runtime, entry point citation
2. **Data stores** — engine, purpose, schema location
3. **External dependencies** — technology dependencies, not packages: what each layer relies on and what it delivers (OUT-10)
4. **Infrastructure** — hosting, orchestration, networking from IaC
5. **CI/CD** — pipelines, triggers, deployment targets
6. **AI/ML and agentic components** — models, prompts, tools, memory, vector stores

Never list a component without a citation. If something is believed present but
cannot be evidenced, label it **"Inferred, not confirmed"**.
