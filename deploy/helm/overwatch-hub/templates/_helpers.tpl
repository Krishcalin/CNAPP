{{/* The release-scoped name every resource uses. */}}
{{- define "overwatch.fullname" -}}
{{- printf "%s-overwatch" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Labels. app.kubernetes.io/name is the release name, as Google Cloud Marketplace's
     Application resource selects on it (marketplace-k8s-app-tools, building-deployer-helm). */}}
{{- define "overwatch.selectorLabels" -}}
app.kubernetes.io/name: {{ .Release.Name | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "overwatch.labels" -}}
{{ include "overwatch.selectorLabels" . }}
app.kubernetes.io/part-of: overwatch
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{/* The hub image: the Azure Marketplace reference when one is set (the CNAB requires
     images from global.azure.images), otherwise image.repository with a digest or a tag. */}}
{{- define "overwatch.image" -}}
{{- $az := dig "azure" "images" "hub" dict (.Values.global | default dict) -}}
{{- if $az.registry -}}
{{- printf "%s/%s:%s" $az.registry $az.image ($az.tag | toString) -}}
{{- else if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion | toString) -}}
{{- end -}}
{{- end -}}

{{/* An Azure value the cluster extension injects; empty when it did not. */}}
{{- define "overwatch.azureValue" -}}
{{- $v := . | default "" | toString -}}
{{- if ne $v "DONOTMODIFY" -}}{{ $v }}{{- end -}}
{{- end -}}

{{/* The ONE marketplace this release bills, from the billing identity present; "" for none.
     Two at once fails the render: a release that could bill one customer twice is refused
     before it exists (the hub refuses it again at run time). */}}
{{- define "overwatch.marketplace" -}}
{{- $mps := list -}}
{{- if .Values.marketplace.aws.productCode -}}{{- $mps = append $mps "aws" -}}{{- end -}}
{{- $plan := include "overwatch.azureValue" (dig "azure" "marketplace" "planId" "" (.Values.global | default dict)) -}}
{{- if $plan -}}{{- $mps = append $mps "azure" -}}{{- end -}}
{{- if .Values.marketplace.gcp.reportingSecret -}}{{- $mps = append $mps "gcp" -}}{{- end -}}
{{- if gt (len $mps) 1 -}}
{{- fail (printf "MonitorCloud bills exactly one marketplace; these values configure %s" (join ", " $mps)) -}}
{{- end -}}
{{- if $mps -}}{{ first $mps }}{{- end -}}
{{- end -}}

{{/* runAsUser / runAsGroup / fsGroup apply only off OpenShift. */}}
{{- define "overwatch.isOpenShift" -}}
{{- $mode := .Values.openshift.adaptSecurityContext | toString -}}
{{- if eq $mode "true" -}}true
{{- else if and (eq $mode "auto") (.Capabilities.APIVersions.Has "security.openshift.io/v1") -}}true
{{- end -}}
{{- end -}}

{{/* Settings both containers need. */}}
{{- define "overwatch.commonEnv" -}}
- name: CNAPP_DB_URL
{{- if .Values.db.existingSecret }}
  valueFrom:
    secretKeyRef:
      name: {{ .Values.db.existingSecret | quote }}
      key: {{ .Values.db.existingSecretKey | quote }}
{{- else }}
  value: {{ .Values.db.url | default "sqlite:////data/overwatch.db" | quote }}
{{- end }}
{{- with .Values.secretsBackend }}
- name: CNAPP_SECRETS_BACKEND
  value: {{ . | quote }}
{{- end }}
- name: HOME
  value: /tmp
{{- end -}}

{{/* High availability (P10.4): "true" when the hub runs as replicas beside a separate
     worker Deployment. Refused without PostgreSQL, because SQLite on one volume cannot be
     shared between pods, and refused with more than one worker on a metered release,
     because the hourly usage record has exactly one sender. */}}
{{- define "overwatch.ha" -}}
{{- if .Values.ha.enabled -}}
{{- $url := .Values.db.url | default "" -}}
{{- if not (or .Values.db.existingSecret (hasPrefix "postgresql://" $url) (hasPrefix "postgres://" $url)) -}}
{{- fail "ha.enabled needs PostgreSQL: set db.existingSecret (a postgresql:// URL) or db.url. SQLite on one volume cannot be shared between replicas." -}}
{{- end -}}
{{- if and (include "overwatch.marketplace" .) (gt (int .Values.ha.workerReplicas) 1) -}}
{{- fail "a metered release sends its hourly usage from exactly one worker: keep ha.workerReplicas at 1" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/* Pod-level settings every hub pod shares. */}}
{{- define "overwatch.podCommon" -}}
# The hub reads no Kubernetes API of the cluster it runs in: no service-account token is
# mounted, and the chart creates no ServiceAccount or RBAC (Google Cloud Marketplace
# forbids both in a chart; Red Hat's restricted SCC needs neither).
automountServiceAccountToken: false
{{- with .Values.serviceAccountName }}
# An EXISTING ServiceAccount, for a cloud workload identity (e.g. IRSA on EKS, which a
# metered AWS listing needs to call MeterUsage). The chart never creates one.
serviceAccountName: {{ . | quote }}
{{- end }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  runAsNonRoot: true
  seccompProfile:
    type: RuntimeDefault
  {{- $openshift := include "overwatch.isOpenShift" . }}
  {{- if not $openshift }}
  {{- with .Values.podSecurityContext }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
  {{- end }}
{{- end -}}

{{/* Scheduling constraints every hub pod shares. */}}
{{- define "overwatch.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* The container hardening both containers carry. */}}
{{- define "overwatch.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
{{- end -}}

{{/* The API and console. Probes: /healthz says the process answers, /readyz that the
     database does (hub/cnapp_api.create_hosted_app); both say nothing else, since a
     kubelet carries no session. The startup probe gives a first start's migrations room
     before liveness can restart the pod mid-migration. */}}
{{- define "overwatch.hubContainer" -}}
- name: hub
  image: {{ include "overwatch.image" . | quote }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["uvicorn", "hub.cnapp_server:create_app", "--factory",
            "--host", "0.0.0.0", "--port", "8080"]
  ports:
    - name: http
      containerPort: 8080
      protocol: TCP
  env:
    {{- include "overwatch.commonEnv" . | nindent 4 }}
    - name: CNAPP_AUTH_MODE
      value: {{ required "auth.mode is required (local or idp)" .Values.auth.mode | quote }}
  startupProbe:
    httpGet:
      path: /healthz
      port: http
    periodSeconds: 10
    failureThreshold: 30
  readinessProbe:
    httpGet:
      path: /readyz
      port: http
    periodSeconds: 10
    failureThreshold: 3
  livenessProbe:
    httpGet:
      path: /healthz
      port: http
    periodSeconds: 20
    failureThreshold: 3
  {{- include "overwatch.containerSecurity" . | nindent 2 }}
  resources:
    {{- toYaml .Values.resources | nindent 4 }}
  volumeMounts:
    - name: data
      mountPath: /data
    - name: tmp
      mountPath: /tmp
{{- end -}}

{{/* The scan worker: drains the scan queue and, on a metered listing, sends the hourly
     usage. It serves nothing, so it has no port and no probe. */}}
{{- define "overwatch.workerContainer" -}}
{{- $mp := include "overwatch.marketplace" . -}}
- name: worker
  image: {{ include "overwatch.image" . | quote }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["python", "-m", "hub.cnapp_worker",
            "--interval", {{ .Values.worker.interval | toString | quote }}]
  env:
    {{- include "overwatch.commonEnv" . | nindent 4 }}
    {{- if $mp }}
    # Marketplace billing: this release bills {{ $mp }} and nothing else.
    - name: CNAPP_MARKETPLACE
      value: {{ $mp | quote }}
    {{- end }}
    {{- if eq $mp "aws" }}
    - name: CNAPP_MARKETPLACE_PRODUCT_CODE
      value: {{ .Values.marketplace.aws.productCode | quote }}
    {{- else if eq $mp "azure" }}
    - name: CNAPP_MARKETPLACE_AZURE_RESOURCE_ID
      value: {{ include "overwatch.azureValue" (dig "azure" "extension" "resourceId" "" .Values.global) | quote }}
    - name: CNAPP_MARKETPLACE_AZURE_PLAN_ID
      value: {{ include "overwatch.azureValue" (dig "azure" "marketplace" "planId" "" .Values.global) | quote }}
    - name: CNAPP_MARKETPLACE_AZURE_CLIENT_ID
      value: {{ include "overwatch.azureValue" (dig "azure" "identity" "clientId" "" .Values.global) | quote }}
    {{- else if eq $mp "gcp" }}
    - name: CNAPP_MARKETPLACE_GCP_SERVICE_NAME
      value: {{ required "marketplace.gcp.serviceName is required with a reporting secret" .Values.marketplace.gcp.serviceName | quote }}
    - name: CNAPP_MARKETPLACE_GCP_SECRET_DIR
      value: /var/run/overwatch/reporting
    {{- end }}
  {{- include "overwatch.containerSecurity" . | nindent 2 }}
  resources:
    {{- toYaml .Values.workerResources | nindent 4 }}
  volumeMounts:
    - name: data
      mountPath: /data
    - name: tmp
      mountPath: /tmp
    {{- if eq $mp "gcp" }}
    - name: reporting
      mountPath: /var/run/overwatch/reporting
      readOnly: true
    {{- end }}
{{- end -}}

{{/* The Google Cloud Marketplace reporting Secret (consumer-id, entitlement-id,
     reporting-key), mounted into the worker only. */}}
{{- define "overwatch.reportingVolume" -}}
{{- if eq (include "overwatch.marketplace" .) "gcp" }}
- name: reporting
  secret:
    secretName: {{ .Values.marketplace.gcp.reportingSecret | quote }}
{{- end }}
{{- end -}}

{{/* Outbound rules for the opt-in NetworkPolicy: DNS, then each listed TCP port. */}}
{{- define "overwatch.egressRules" -}}
- ports:
    - port: 53
      protocol: UDP
    - port: 53
      protocol: TCP
- ports:
    {{- range .Values.networkPolicy.egressPorts }}
    - port: {{ . }}
      protocol: TCP
    {{- end }}
{{- end -}}
