{{/*
Expand the name of the chart.
*/}}
{{- define "admin-service.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "admin-service.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "admin-service.labels" -}}
helm.sh/chart: {{ include "admin-service.name" . }}-{{ .Chart.Version }}
{{ include "admin-service.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "admin-service.selectorLabels" -}}
app.kubernetes.io/name: {{ include "admin-service.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
