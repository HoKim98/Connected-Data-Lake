{{- define "console.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "console.fullname" -}}
{{- default (printf "%s-%s" .Release.Name (include "console.name" .)) .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "console.labels" -}}
app.kubernetes.io/name: {{ include "console.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "console.selector" -}}
app.kubernetes.io/name: {{ include "console.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "console.claim" -}}
{{- default (include "console.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}
{{/* 교시: "get.mobilex.kr 가 새 버전을 k8s deployment 방식으로 롤아웃하면, 전세계의 컨트롤러들이 이를 주기적으로 확인해 스스로를 롤아웃하는 방식이다." */}}
{{- define "console.releases.name" -}}
{{- printf "%s-releases" (include "console.fullname" . | trunc 54 | trimSuffix "-") -}}
{{- end -}}
{{- define "console.releases.selector" -}}
app.kubernetes.io/name: {{ include "console.releases.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
