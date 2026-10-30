{{/* 교시: "배포 시 독립적인 helm 차트로 한다." */}}
{{- define "wasm-direct-relay.fullname" -}}
{{- default .Release.Name .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "wasm-direct-relay.selectorLabels" -}}
app.kubernetes.io/name: {{ include "wasm-direct-relay.fullname" . }}
{{- end -}}

{{- define "wasm-direct-relay.labels" -}}
{{ include "wasm-direct-relay.selectorLabels" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
