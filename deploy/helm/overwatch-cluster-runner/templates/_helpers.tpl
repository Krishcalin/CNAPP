{{/* The release-scoped name every resource uses. */}}
{{- define "owcr.fullname" -}}
{{- printf "%s-overwatch-runner" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "owcr.selectorLabels" -}}
app.kubernetes.io/name: overwatch-cluster-runner
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "owcr.labels" -}}
{{ include "owcr.selectorLabels" . }}
app.kubernetes.io/part-of: overwatch
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{/* Is this a real install? Nothing but the notes renders until hub.url is set. */}}
{{- define "owcr.enabled" -}}
{{- if .Values.hub.url -}}true{{- end -}}
{{- end -}}

{{/* The image, by digest only. A real install without one fails to render. */}}
{{- define "owcr.image" -}}
{{- if not .Values.image.digest -}}
{{- fail "image.digest is required: the runner image is pinned by digest (sha256:...), never a tag" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- end -}}

{{/* The namespace the node-scan DaemonSet runs in. */}}
{{- define "owcr.nodeNamespace" -}}
{{- .Values.nodeScan.namespace | default .Release.Namespace -}}
{{- end -}}

{{/* Everything a real install needs, refused with a reason when missing. */}}
{{- define "owcr.validate" -}}
{{- if not .Values.hub.scopeUid -}}
{{- fail "hub.scopeUid is required: this cluster's scope in the hub (k8s.cluster.<kube-system UID>)" -}}
{{- end -}}
{{- if not .Values.hub.tokenSecret.name -}}
{{- fail "hub.tokenSecret.name is required: an existing Secret holding an ingest-tier hub token" -}}
{{- end -}}
{{- if .Values.networkPolicy.enabled -}}
{{- if not .Values.networkPolicy.hubCIDRs -}}
{{- fail "networkPolicy.hubCIDRs is required: the runner may reach only the hub, the API server and the cluster's own ranges" -}}
{{- end -}}
{{- if not .Values.networkPolicy.apiServerCIDRs -}}
{{- fail "networkPolicy.apiServerCIDRs is required: the cluster runner reads the API server" -}}
{{- end -}}
{{- if and (or .Values.tls.enabled .Values.ai.enabled) (not .Values.networkPolicy.clusterCIDRs) -}}
{{- fail "networkPolicy.clusterCIDRs is required with tls or ai enabled: the probes reach only the pod and Service ranges" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The hub connection every container gets. */}}
{{- define "owcr.hubEnv" -}}
- name: OW_HUB_URL
  value: {{ .Values.hub.url | quote }}
- name: OW_SCOPE_UID
  value: {{ .Values.hub.scopeUid | quote }}
- name: OW_TOKEN_FILE
  value: /var/run/overwatch/token
{{- if .Values.hub.caConfigMap.name }}
- name: OW_HUB_CA_FILE
  value: /var/run/overwatch-ca/ca.crt
{{- end }}
{{- end -}}

{{- define "owcr.hubMounts" -}}
- name: hub-token
  mountPath: /var/run/overwatch
  readOnly: true
{{- if .Values.hub.caConfigMap.name }}
- name: hub-ca
  mountPath: /var/run/overwatch-ca
  readOnly: true
{{- end }}
- name: tmp
  mountPath: /tmp
{{- end -}}

{{- define "owcr.hubVolumes" -}}
- name: hub-token
  secret:
    secretName: {{ .Values.hub.tokenSecret.name | quote }}
    defaultMode: 0440
    items:
      - key: {{ .Values.hub.tokenSecret.key | quote }}
        path: token
{{- if .Values.hub.caConfigMap.name }}
- name: hub-ca
  configMap:
    name: {{ .Values.hub.caConfigMap.name | quote }}
    items:
      - key: {{ .Values.hub.caConfigMap.key | quote }}
        path: ca.crt
{{- end }}
- name: tmp
  emptyDir:
    sizeLimit: 64Mi
{{- end -}}

{{/* The container security context both workloads share: nothing beyond reading files. */}}
{{- define "owcr.containerSecurity" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* Egress both pods need: DNS (the hub's name) and the hub. */}}
{{- define "owcr.baseEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
  ports:
    - {port: 53, protocol: UDP}
    - {port: 53, protocol: TCP}
- to:
    {{- range .Values.networkPolicy.hubCIDRs }}
    - ipBlock:
        cidr: {{ . | quote }}
    {{- end }}
  ports:
    - {port: {{ .Values.networkPolicy.hubPort }}, protocol: TCP}
{{- end -}}
