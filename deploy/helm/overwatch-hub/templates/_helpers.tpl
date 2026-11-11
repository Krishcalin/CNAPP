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
{{- fail (printf "OverWatch bills exactly one marketplace; these values configure %s" (join ", " $mps)) -}}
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
