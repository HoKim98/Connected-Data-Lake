{{- define "controller.name" -}}
{{- printf "%s-node" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "controller.selector" -}}
app.kubernetes.io/name: wasm-direct-controller
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "controller.labels" -}}
{{ include "controller.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
