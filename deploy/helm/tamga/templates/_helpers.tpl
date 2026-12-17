{{/*
Names and labels. Every helper that works on one component takes a dict:
  root       the chart's root context ($)
  component  proxy, console, analyzer, scanner, classifier, postgresql,
             redis, nats or migrations
and some take more (cfg, image, replicas, name, value).
*/}}

{{- define "tamga.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tamga.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* <fullname>-<component>, kept under 63 characters: the fullname is cut to 48. */}}
{{- define "tamga.componentName" -}}
{{- printf "%s-%s" (include "tamga.fullname" .root | trunc 48 | trimSuffix "-") .component -}}
{{- end -}}

{{- define "tamga.selectorLabels" -}}
app.kubernetes.io/name: {{ include "tamga.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "tamga.labels" -}}
{{ include "tamga.selectorLabels" . }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "tamga.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "tamga.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
An image reference. Takes root, image (the component's image block) and
defaultTag. global.imageRegistry replaces the component's registry. With a
digest the reference is repository[:tag]@digest.
*/}}
{{- define "tamga.image" -}}
{{- $img := .image -}}
{{- $registry := default $img.registry .root.Values.global.imageRegistry -}}
{{- $repo := $img.repository -}}
{{- if $registry -}}
{{- $repo = printf "%s/%s" (trimSuffix "/" $registry) $repo -}}
{{- end -}}
{{- $tag := default .defaultTag $img.tag -}}
{{- if $img.digest -}}
{{- if $tag -}}
{{- printf "%s:%s@%s" $repo $tag $img.digest -}}
{{- else -}}
{{- printf "%s@%s" $repo $img.digest -}}
{{- end -}}
{{- else -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end -}}

{{/* Release images are tagged with the version tag, v0.9.0. */}}
{{- define "tamga.appTag" -}}
{{- printf "v%s" .Chart.AppVersion -}}
{{- end -}}

{{- define "tamga.imagePullSecrets" -}}
{{- with .Values.global.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* The pod's security context: global.podSecurityContext, then the component's on top. Takes root and cfg. */}}
{{- define "tamga.podSecurityContext" -}}
{{- $base := deepCopy .root.Values.global.podSecurityContext -}}
{{- toYaml (mergeOverwrite $base (deepCopy (default dict .cfg.podSecurityContext))) -}}
{{- end -}}

{{/* The container's security context, the same way. */}}
{{- define "tamga.securityContext" -}}
{{- $base := deepCopy .root.Values.global.securityContext -}}
{{- toYaml (mergeOverwrite $base (deepCopy (default dict .cfg.securityContext))) -}}
{{- end -}}

{{/* nodeSelector, tolerations and affinity of a component. Takes cfg. */}}
{{- define "tamga.scheduling" -}}
{{- with .cfg.nodeSelector }}
nodeSelector: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .cfg.tolerations }}
tolerations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .cfg.affinity }}
affinity: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Spread the pods of a component over nodes. Takes root, component and cfg. */}}
{{- define "tamga.topologySpread" -}}
{{- if .cfg.topologySpreadConstraints }}
topologySpreadConstraints: {{- toYaml .cfg.topologySpreadConstraints | nindent 2 }}
{{- else if .root.Values.topologySpread.enabled }}
topologySpreadConstraints:
  - maxSkew: {{ .root.Values.topologySpread.maxSkew }}
    topologyKey: {{ .root.Values.topologySpread.topologyKey }}
    whenUnsatisfiable: {{ .root.Values.topologySpread.whenUnsatisfiable }}
    labelSelector:
      matchLabels: {{- include "tamga.selectorLabels" (dict "root" .root "component" .component) | nindent 8 }}
{{- end }}
{{- end -}}

{{/*
A PodDisruptionBudget, rendered only when it cannot block a node drain: with
an integer minAvailable the replica count must be above it. A percentage is
rendered as given. Takes root, component, cfg and replicas.
*/}}
{{- define "tamga.pdb" -}}
{{- $pdb := .cfg.podDisruptionBudget -}}
{{- $min := $pdb.minAvailable -}}
{{- $render := false -}}
{{- if $pdb.enabled -}}
{{- if and (kindIs "string" $min) (hasSuffix "%" $min) -}}
{{- $render = true -}}
{{- else if gt (int .replicas) (int $min) -}}
{{- $render = true -}}
{{- end -}}
{{- end -}}
{{- if $render }}
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: {{ include "tamga.componentName" . }}
  labels: {{- include "tamga.labels" . | nindent 4 }}
spec:
  minAvailable: {{ $min }}
  selector:
    matchLabels: {{- include "tamga.selectorLabels" . | nindent 6 }}
{{- end }}
{{- end -}}

{{/*
Secrets. The "default" Secret is secrets.existingSecret, or the one the chart
creates. Admin key, service tokens and (unless a component has its own
Secret) the PostgreSQL and Redis passwords are read from it.
*/}}
{{- define "tamga.secretName" -}}
{{- default (include "tamga.fullname" .) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "tamga.pgSecretName" -}}
{{- default (include "tamga.secretName" .) .Values.postgresql.auth.existingSecret -}}
{{- end -}}

{{- define "tamga.pgSecretKey" -}}
{{- if .Values.postgresql.auth.existingSecret -}}{{- .Values.postgresql.auth.secretKey -}}{{- else -}}POSTGRES_PASSWORD{{- end -}}
{{- end -}}

{{- define "tamga.redisSecretName" -}}
{{- default (include "tamga.secretName" .) .Values.redis.auth.existingSecret -}}
{{- end -}}

{{- define "tamga.redisSecretKey" -}}
{{- if .Values.redis.auth.existingSecret -}}{{- .Values.redis.auth.secretKey -}}{{- else -}}REDIS_PASSWORD{{- end -}}
{{- end -}}

{{/* A variable read from a key of the default Secret. Takes root, name, key and optionally optional. */}}
{{- define "tamga.secretEnv" -}}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ include "tamga.secretName" .root }}
      key: {{ .key }}
      {{- if get . "optional" }}
      optional: true
      {{- end }}
{{- end -}}

{{/*
The database URL as the variable .name. The bundled database: the password
comes from the Secret and Kubernetes places it in the URL ($(VAR) in an env
value), so the URL, which holds the password, is never written into the pod
spec. An external database: the whole URL is read from the Secret.
*/}}
{{- define "tamga.dbEnv" -}}
{{- if .root.Values.postgresql.enabled }}
- name: POSTGRES_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "tamga.pgSecretName" .root }}
      key: {{ include "tamga.pgSecretKey" .root }}
- name: {{ .name }}
  value: {{ printf "postgresql://%s:$(POSTGRES_PASSWORD)@%s:5432/%s" .root.Values.postgresql.auth.username (include "tamga.componentName" (dict "root" .root "component" "postgresql")) .root.Values.postgresql.auth.database | quote }}
{{- else }}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.externalDatabase.existingSecret }}
      key: {{ .root.Values.externalDatabase.secretKey }}
{{- end }}
{{- end -}}

{{/* REDIS_URL, the same way. Takes root. */}}
{{- define "tamga.redisEnv" -}}
{{- if .Values.redis.enabled }}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "tamga.redisSecretName" . }}
      key: {{ include "tamga.redisSecretKey" . }}
- name: REDIS_URL
  value: {{ printf "redis://:$(REDIS_PASSWORD)@%s:6379" (include "tamga.componentName" (dict "root" . "component" "redis")) | quote }}
{{- else }}
- name: REDIS_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.externalRedis.existingSecret }}
      key: {{ .Values.externalRedis.secretKey }}
{{- end }}
{{- end -}}

{{/*
A value for the chart's own Secret. Takes name (for the message), key, value
and data (the data of the Secret that is in the cluster now, or an empty
dict). A value you gave wins; otherwise the one already in the cluster stays;
otherwise a new one is generated. lookup returns nothing under helm template.
*/}}
{{- define "tamga.secretValue" -}}
{{- if .value -}}
{{- include "tamga.checkValue" (dict "name" .name "value" .value) -}}
{{- .value -}}
{{- else if hasKey .data .key -}}
{{- index .data .key | b64dec -}}
{{- else -}}
{{- randAlphaNum 40 -}}
{{- end -}}
{{- end -}}

{{/* Fails on a known placeholder. Prints nothing. */}}
{{- define "tamga.checkValue" -}}
{{- $v := lower (trim (toString .value)) -}}
{{- if or (has $v (list "change-me" "changeme" "change_me" "replace-me" "replaceme" "replace_me" "password" "passwd" "secret" "admin" "tamga" "test" "default" "example" "todo" "xxx" "xxxx" "none" "null" "lint-only-not-a-key")) (hasPrefix "change" $v) (hasPrefix "replace" $v) (hasPrefix "your-" $v) (hasPrefix "your_" $v) (hasPrefix "<" $v) (contains "placeholder" $v) (contains "changeme" $v) (contains "change-me" $v) -}}
{{- fail (printf "%s is a placeholder value (%q). Leave it empty to have one generated, or give a real secret." .name .value) -}}
{{- end -}}
{{- end -}}

{{/*
Everything the chart refuses, in one place. Rendered by validate.yaml; prints
nothing.
*/}}
{{- define "tamga.validate" -}}
{{- $v := .Values -}}
{{- if not $v.postgresql.enabled -}}
{{- if not $v.externalDatabase.existingSecret -}}
{{- fail "postgresql.enabled is false: set externalDatabase.existingSecret to a Secret that holds the connection URL under externalDatabase.secretKey" -}}
{{- end -}}
{{- end -}}
{{- if not $v.redis.enabled -}}
{{- if not $v.externalRedis.existingSecret -}}
{{- fail "redis.enabled is false: set externalRedis.existingSecret to a Secret that holds the Redis URL under externalRedis.secretKey" -}}
{{- end -}}
{{- end -}}
{{- if $v.secrets.existingSecret -}}
{{- range $k := list "adminKey" "analyzerToken" "scannerServiceToken" "classifierToken" "jwtSecret" "vaultKey" "findingHashKey" -}}
{{- if get $v.secrets $k -}}
{{- fail (printf "secrets.%s and secrets.existingSecret are both set; keep one (with existingSecret, put the value in that Secret)" $k) -}}
{{- end -}}
{{- end -}}
{{- if and $v.postgresql.enabled $v.postgresql.auth.password -}}
{{- fail "postgresql.auth.password and secrets.existingSecret are both set; put POSTGRES_PASSWORD in that Secret" -}}
{{- end -}}
{{- if and $v.redis.enabled $v.redis.auth.password -}}
{{- fail "redis.auth.password and secrets.existingSecret are both set; put REDIS_PASSWORD in that Secret" -}}
{{- end -}}
{{- end -}}
{{- if and $v.postgresql.auth.existingSecret $v.postgresql.auth.password -}}
{{- fail "postgresql.auth.password and postgresql.auth.existingSecret are both set; keep one" -}}
{{- end -}}
{{- if and $v.redis.auth.existingSecret $v.redis.auth.password -}}
{{- fail "redis.auth.password and redis.auth.existingSecret are both set; keep one" -}}
{{- end -}}
{{- range $k := list "jwtSecret" "vaultKey" "findingHashKey" -}}
{{- with get $v.secrets $k -}}
{{- include "tamga.checkValue" (dict "name" (printf "secrets.%s" $k) "value" .) -}}
{{- end -}}
{{- end -}}
{{- if $v.postgresql.auth.password -}}
{{- include "tamga.checkValue" (dict "name" "postgresql.auth.password" "value" $v.postgresql.auth.password) -}}
{{- end -}}
{{- if $v.redis.auth.password -}}
{{- include "tamga.checkValue" (dict "name" "redis.auth.password" "value" $v.redis.auth.password) -}}
{{- end -}}
{{- if $v.ingress.enabled -}}
{{- if and (not $v.ingress.proxy.host) (not $v.ingress.console.host) -}}
{{- fail "ingress.enabled is true: set ingress.proxy.host and/or ingress.console.host" -}}
{{- end -}}
{{- if and $v.ingress.console.host (not $v.console.enabled) -}}
{{- fail "ingress.console.host is set but console.enabled is false" -}}
{{- end -}}
{{- end -}}
{{- if and $v.serviceMonitor.enabled (not $v.serviceMonitor.authorization.secretName) -}}
{{- fail "serviceMonitor.enabled is true: set serviceMonitor.authorization.secretName; /api/v1/metrics answers 401 without a management credential (see values.yaml)" -}}
{{- end -}}
{{- if $v.oidc -}}
{{- include "tamga.oidcValidate" . -}}
{{- end -}}
{{- $chartSets := list "TAMGA_ADMIN_KEY" "TAMGA_DB_URL" "REDIS_URL" "TAMGA_PROXY_PORT" "TAMGA_POLICY_PATH" "TAMGA_ANALYZER_ADDR" "TAMGA_ANALYZER_HTTP_URL" "TAMGA_ANALYZER_SEND_CONTENT" "TAMGA_CLASSIFIER_ADDR" "TAMGA_SCANNER_SERVICE_ADDR" "TAMGA_REQUIRE_SERVICE_TOKENS" "TAMGA_TRUSTED_PROXIES" "TAMGA_MOCK_UPSTREAM" "TAMGA_CORS_ORIGINS" "TAMGA_SSO_DEFAULT_ROLE" "TAMGA_RETENTION_ENABLED" "TAMGA_OTEL_ENDPOINT" "TAMGA_OTEL_SAMPLE_RATE" "TAMGA_TLS_CERT" "TAMGA_TLS_KEY" -}}
{{- if $v.nats.enabled -}}
{{- $chartSets = append $chartSets "TAMGA_NATS_URL" -}}
{{- end -}}
{{- range $name, $val := ($v.proxy.env | default dict) -}}
{{- if has $name $chartSets -}}
{{- fail (printf "proxy.env.%s: the chart sets this variable itself; use the value it names in values.yaml (TAMGA_TLS_CERT and TAMGA_TLS_KEY: terminate TLS at the Ingress)" $name) -}}
{{- end -}}
{{- if and (regexMatch "(?i)(_KEY|_SECRET|_TOKEN|_PASSWORD|_WEBHOOK_URL)$" $name) (ne $name "TAMGA_REQUIRE_KEY") -}}
{{- fail (printf "proxy.env.%s: a secret does not belong in the pod spec; use proxy.extraSecretEnv or secrets.*" $name) -}}
{{- end -}}
{{- end -}}
{{- range $name, $val := ($v.analyzer.env | default dict) -}}
{{- if has $name (list "DATABASE_URL" "TAMGA_GRPC_PORT" "TAMGA_ANALYZER_WORKERS" "TAMGA_LLM_JUDGE" "TAMGA_ANALYZER_TOKEN" "TAMGA_REQUIRE_SERVICE_TOKENS" "HOME") -}}
{{- fail (printf "analyzer.env.%s: the chart sets this variable itself" $name) -}}
{{- end -}}
{{- if regexMatch "(?i)(_KEY|_SECRET|_TOKEN|_PASSWORD)$" $name -}}
{{- fail (printf "analyzer.env.%s: a secret does not belong in the pod spec; use analyzer.extraSecretEnv" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* A short hash of everything the migration Job runs with. */}}
{{- define "tamga.migrationsHash" -}}
{{- list .Values.migrations .Values.global .Values.serviceAccount .Values.secrets.existingSecret .Values.postgresql.enabled .Values.postgresql.auth .Values.externalDatabase .Chart.Version ((.Files.Glob "files/migrat*").AsConfig) ((.Files.Glob "files/migrations/*.up.sql").AsConfig) | toJson | sha256sum | trunc 8 -}}
{{- end -}}

{{/*
The proxy reads its database and Redis once, when it starts, and goes on in
memory when they do not answer. So it starts after them: after the last
migration is recorded, or, with migrations.enabled false, after the database
accepts connections. An external Redis is not waited for.
*/}}
{{- define "tamga.waitInit" -}}
{{- $m := .Values.migrations -}}
- name: wait-for-data
  image: {{ include "tamga.image" (dict "root" . "image" $m.image "defaultTag" "") | quote }}
  imagePullPolicy: {{ $m.image.pullPolicy }}
  securityContext: {{- include "tamga.securityContext" (dict "root" . "cfg" $m) | nindent 4 }}
  command:
    - sh
    - -c
    - |
{{ .Files.Get "files/wait.sh" | indent 6 }}
  env:
    - name: HOME
      value: /tmp
    - name: WAIT_SECONDS
      value: {{ $m.waitSeconds | quote }}
    {{- if $m.enabled }}
    - name: LAST_MIGRATION
      value: {{ include "tamga.lastMigration" . | quote }}
    {{- end }}
    {{- if .Values.redis.enabled }}
    - name: REDIS_HOST
      value: {{ include "tamga.componentName" (dict "root" . "component" "redis") | quote }}
    {{- end }}
    {{- if .Values.classifier.enabled }}
    - name: CLASSIFIER_HOST
      value: {{ include "tamga.componentName" (dict "root" . "component" "classifier") | quote }}
    {{- end }}
    {{- include "tamga.dbEnv" (dict "root" . "name" "TAMGA_DB_URL") | nindent 4 }}
  resources: {{- toYaml $m.resources | nindent 4 }}
{{- end -}}

{{- define "tamga.lastMigration" -}}
{{- $last := "" -}}
{{- range $path, $_ := .Files.Glob "files/migrations/*.up.sql" -}}
{{- $last = trimSuffix ".up.sql" (base $path) -}}
{{- end -}}
{{- $last -}}
{{- end -}}

{{/* storageClassName for a claim: empty leaves the line out, "-" writes "". Takes the persistence block. */}}
{{- define "tamga.storageClass" -}}
{{- if .storageClass -}}
{{- if eq .storageClass "-" -}}
storageClassName: ""
{{- else -}}
storageClassName: {{ .storageClass | quote }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* A NetworkPolicy peer: the pods of one component of this release. Takes root and component. */}}
{{- define "tamga.peer" -}}
- podSelector:
    matchLabels:
      app.kubernetes.io/instance: {{ .root.Release.Name }}
      app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/*
Company sign-in (oidc.*). The URLs the browser uses, taken from the values or
from the Ingress hosts. Each takes the root context and is empty when it cannot
build one; tamga.oidcValidate refuses that.
*/}}
{{- define "tamga.oidcRedirectUrl" -}}
{{- if .Values.oidc.redirectUrl -}}
{{- .Values.oidc.redirectUrl -}}
{{- else if and .Values.ingress.enabled .Values.ingress.proxy.host -}}
{{- printf "%s://%s/api/v1/auth/oidc/callback" (ternary "https" "http" .Values.ingress.tls.enabled) .Values.ingress.proxy.host -}}
{{- end -}}
{{- end -}}

{{- define "tamga.oidcConsoleUrl" -}}
{{- if .Values.oidc.consoleUrl -}}
{{- .Values.oidc.consoleUrl -}}
{{- else if and .Values.ingress.enabled .Values.ingress.console.host -}}
{{- printf "%s://%s" (ternary "https" "http" .Values.ingress.tls.enabled) .Values.ingress.console.host -}}
{{- else if eq (len .Values.proxy.corsOrigins) 1 -}}
{{- index .Values.proxy.corsOrigins 0 -}}
{{- end -}}
{{- end -}}

{{/* TAMGA_OIDC_ROLE_MAP, group=role pairs in the order of the group names. */}}
{{- define "tamga.oidcRoleMap" -}}
{{- $pairs := list -}}
{{- range $group, $role := .Values.oidc.roleMap -}}
{{- $pairs = append $pairs (printf "%s=%s" $group $role) -}}
{{- end -}}
{{- join "," $pairs -}}
{{- end -}}

{{/* The port the proxy reaches the provider on: the issuer's, 443 without one. */}}
{{- define "tamga.oidcIssuerPort" -}}
{{- $port := regexFind ":[0-9]+$" (regexFind "^https?://[^/]+" .Values.oidc.issuer) | trimPrefix ":" -}}
{{- default "443" $port -}}
{{- end -}}

{{/*
Fails unless the value is an https address, or an http one for this machine
(the proxy's rule). Takes name and value. Prints nothing.
*/}}
{{- define "tamga.oidcCheckUrl" -}}
{{- if not (regexMatch "^https?://[^/?#@\\s]+" .value) -}}
{{- fail (printf "%s is not a URL such as https://login.example.com (got %q); it must not contain credentials, a query or a fragment" .name .value) -}}
{{- end -}}
{{- if regexMatch "[?#@]" .value -}}
{{- fail (printf "%s must not contain credentials, a query or a fragment (got %q)" .name .value) -}}
{{- end -}}
{{- if not (or (hasPrefix "https://" .value) (regexMatch "^http://(localhost|127(\\.[0-9]{1,3}){3}|\\[::1\\])([:/]|$)" .value)) -}}
{{- fail (printf "%s must use https (got %q); plain http is accepted only for this machine: localhost, 127.0.0.1, [::1]" .name .value) -}}
{{- end -}}
{{- end -}}

{{/* Everything company sign-in refuses. Called by tamga.validate; prints nothing. */}}
{{- define "tamga.oidcValidate" -}}
{{- $v := .Values -}}
{{- $o := $v.oidc -}}
{{- if not $o.enabled -}}
{{- range $name, $val := dict "issuer" $o.issuer "clientId" $o.clientId "existingSecret" $o.existingSecret "redirectUrl" $o.redirectUrl "consoleUrl" $o.consoleUrl "roleMap" $o.roleMap "groupsClaim" $o.groupsClaim "scopes" $o.scopes "emailDomains" $o.emailDomains "caSecret" $o.caSecret "egress.to" $o.egress.to "egress.ports" $o.egress.ports -}}
{{- if $val -}}
{{- fail (printf "oidc.%s is set but oidc.enabled is false: set oidc.enabled to turn company sign-in on, or remove the value" $name) -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- $missing := list -}}
{{- range $name, $val := dict "issuer" $o.issuer "clientId" $o.clientId "existingSecret" $o.existingSecret -}}
{{- if not $val -}}
{{- $missing = append $missing (printf "oidc.%s" $name) -}}
{{- end -}}
{{- end -}}
{{- if $missing -}}
{{- fail (printf "company sign-in is half configured: oidc.enabled is true but these are not set: %s; it needs oidc.issuer, oidc.clientId and oidc.existingSecret (a Secret with the client secret under oidc.secretKey)" (join ", " (sortAlpha $missing))) -}}
{{- end -}}
{{- include "tamga.oidcCheckUrl" (dict "name" "oidc.issuer" "value" $o.issuer) -}}
{{- $redirect := include "tamga.oidcRedirectUrl" . -}}
{{- $console := include "tamga.oidcConsoleUrl" . -}}
{{- if not $redirect -}}
{{- fail "oidc.redirectUrl is empty and there is no ingress.proxy.host (with ingress.enabled) to build it from: set oidc.redirectUrl to the proxy's address as the browser reaches it, followed by /api/v1/auth/oidc/callback" -}}
{{- end -}}
{{- if not $console -}}
{{- fail "oidc.consoleUrl is empty and there is no ingress.console.host (with ingress.enabled) or single proxy.corsOrigins entry to build it from: set oidc.consoleUrl to the console's origin as the browser sees it" -}}
{{- end -}}
{{- include "tamga.oidcCheckUrl" (dict "name" "oidc.redirectUrl" "value" $redirect) -}}
{{- include "tamga.oidcCheckUrl" (dict "name" "oidc.consoleUrl" "value" $console) -}}
{{- if not (regexMatch "^https?://[^/]+/api/v1/auth/oidc/callback$" $redirect) -}}
{{- fail (printf "oidc.redirectUrl must be the proxy's own address as the browser reaches it, followed by /api/v1/auth/oidc/callback (got %q)" $redirect) -}}
{{- end -}}
{{- if not (regexMatch "^https?://[^/]+$" $console) -}}
{{- fail (printf "oidc.consoleUrl must be an origin (scheme, host and port) without a path (got %q)" $console) -}}
{{- end -}}
{{- if ne (hasPrefix "https://" $redirect) (hasPrefix "https://" $console) -}}
{{- fail "the redirect URL and the console's address must both use https, or both http: a browser does not send the session cookie from one to the other" -}}
{{- end -}}
{{- range $group, $role := $o.roleMap -}}
{{- if or (not $group) (contains "," $group) -}}
{{- fail (printf "oidc.roleMap: the group name %q is empty or has a comma, and cannot be written in TAMGA_OIDC_ROLE_MAP; map the group by its id" $group) -}}
{{- end -}}
{{- end -}}
{{- if and $o.scopes (not (has "openid" $o.scopes)) -}}
{{- fail "oidc.scopes must contain openid: without it the provider sends no ID token" -}}
{{- end -}}
{{- if and (not $v.secrets.existingSecret) $v.secrets.jwtSecret (lt (len $v.secrets.jwtSecret) 32) -}}
{{- fail "secrets.jwtSecret must be 32 characters or more for company sign-in; leave it empty to have one generated" -}}
{{- end -}}
{{- range $name, $_ := ($v.proxy.env | default dict) -}}
{{- if hasPrefix "TAMGA_OIDC_" $name -}}
{{- fail (printf "proxy.env.%s and oidc.enabled are both set: the chart sets the TAMGA_OIDC_ variables from oidc.*; use those values" $name) -}}
{{- end -}}
{{- end -}}
{{- range $v.proxy.extraSecretEnv -}}
{{- if hasPrefix "TAMGA_OIDC_" .name -}}
{{- fail (printf "proxy.extraSecretEnv %s and oidc.enabled are both set: the chart sets the TAMGA_OIDC_ variables from oidc.*; use those values" .name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The TAMGA_OIDC_ variables of the proxy. Takes the root context. */}}
{{- define "tamga.oidcEnv" -}}
{{- $o := .Values.oidc -}}
- name: TAMGA_OIDC_ISSUER
  value: {{ $o.issuer | quote }}
- name: TAMGA_OIDC_CLIENT_ID
  value: {{ $o.clientId | quote }}
- name: TAMGA_OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ $o.existingSecret }}
      key: {{ $o.secretKey }}
- name: TAMGA_OIDC_REDIRECT_URL
  value: {{ include "tamga.oidcRedirectUrl" . | quote }}
- name: TAMGA_OIDC_CONSOLE_URL
  value: {{ include "tamga.oidcConsoleUrl" . | quote }}
{{- if $o.roleMap }}
- name: TAMGA_OIDC_ROLE_MAP
  value: {{ include "tamga.oidcRoleMap" . | quote }}
{{- end }}
{{- if $o.groupsClaim }}
- name: TAMGA_OIDC_GROUPS_CLAIM
  value: {{ $o.groupsClaim | quote }}
{{- end }}
{{- if $o.scopes }}
- name: TAMGA_OIDC_SCOPES
  value: {{ join " " $o.scopes | quote }}
{{- end }}
{{- if $o.emailDomains }}
- name: TAMGA_OIDC_EMAIL_DOMAINS
  value: {{ join "," $o.emailDomains | quote }}
{{- end }}
{{- if $o.caSecret }}
- name: TAMGA_OIDC_CA_FILE
  value: /etc/tamga-oidc-ca/ca.crt
{{- end }}
{{- end -}}
