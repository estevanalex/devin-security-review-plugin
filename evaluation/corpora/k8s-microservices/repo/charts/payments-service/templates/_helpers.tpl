{{/*
Expand the name of the chart.
*/}}
{{- define "payments-service.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "payments-service.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "payments-service.labels" -}}
helm.sh/chart: {{ include "payments-service.name" . }}-{{ .Chart.Version }}
{{ include "payments-service.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "payments-service.selectorLabels" -}}
app.kubernetes.io/name: {{ include "payments-service.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
