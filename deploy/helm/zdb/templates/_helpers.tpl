{{/*
Expand the name of the chart.
*/}}
{{- define "zdb.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "zdb.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "zdb.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Headless service name for StatefulSet peer DNS.
*/}}
{{- define "zdb.headlessName" -}}
{{- printf "%s-headless" (include "zdb.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "zdb.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels
*/}}
{{- define "zdb.selectorLabels" -}}
app.kubernetes.io/name: {{ include "zdb.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: core
{{- end -}}

{{/*
Common labels
*/}}
{{- define "zdb.labels" -}}
helm.sh/chart: {{ include "zdb.chart" . }}
{{ include "zdb.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Resolve the admin HTTP port from service.adminPort (if set) or service.ports.httpAdmin.
*/}}
{{- define "zdb.adminPort" -}}
{{- if .Values.service.adminPort -}}
{{- .Values.service.adminPort -}}
{{- else -}}
{{- .Values.service.ports.httpAdmin -}}
{{- end -}}
{{- end -}}

{{/*
Render pod annotations, deriving default Prometheus scrape port from zdb.adminPort
with override support via metrics.prometheusPort or podAnnotations.
*/}}
{{- define "zdb.podAnnotations" -}}
{{- $adminPort := include "zdb.adminPort" . -}}
{{- $defaults := dict -}}
{{- if .Values.metrics.prometheusScrape -}}
{{- $_ := set $defaults "prometheus.io/scrape" "true" -}}
{{- $scrapePort := $adminPort -}}
{{- if .Values.metrics.prometheusPort -}}
{{- $scrapePort = toString .Values.metrics.prometheusPort -}}
{{- end -}}
{{- $_ := set $defaults "prometheus.io/port" $scrapePort -}}
{{- $_ := set $defaults "prometheus.io/path" (.Values.metrics.prometheusPath | default "/metrics") -}}
{{- end -}}
{{- $userAnnotations := dict -}}
{{- if .Values.podAnnotations -}}
{{- $userAnnotations = deepCopy .Values.podAnnotations -}}
{{- end -}}
{{- $merged := mergeOverwrite $defaults $userAnnotations -}}
{{- if $merged -}}
{{- toYaml $merged -}}
{{- end -}}
{{- end -}}
