{{/* 교시: "배포 시 독립적인 helm 차트로 한다." */}}
{{- define "wasm-direct-kv.fullname" -}}
{{- default .Release.Name .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "wasm-direct-kv.labels" -}}
app.kubernetes.io/name: {{ include "wasm-direct-kv.fullname" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
