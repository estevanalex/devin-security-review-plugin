{{/*
Expand the name of the chart.
*/}}
{{- define "reporting-service.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "reporting-service.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "reporting-service.labels" -}}
helm.sh/chart: {{ include "reporting-service.name" . }}-{{ .Chart.Version }}
{{ include "reporting-service.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "reporting-service.selectorLabels" -}}
app.kubernetes.io/name: {{ include "reporting-service.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
