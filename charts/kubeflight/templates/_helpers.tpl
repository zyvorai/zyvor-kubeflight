{{- define "kubeflight.name" -}}kubeflight{{- end -}}
{{- define "kubeflight.fullname" -}}{{ .Release.Name }}{{- end -}}
{{- define "kubeflight.sa" -}}{{- if .Values.serviceAccount.name -}}{{ .Values.serviceAccount.name }}{{- else -}}{{ include "kubeflight.fullname" . }}{{- end -}}{{- end -}}
{{- define "kubeflight.labels" -}}
app.kubernetes.io/name: {{ include "kubeflight.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* "true" when the Gateway API front door should render: gateway.enabled=true, or "auto" and the GatewayClass exists. */}}
{{- define "kubeflight.gatewayEnabled" -}}
{{- if eq (toString .Values.gateway.enabled) "true" -}}true
{{- else if eq (toString .Values.gateway.enabled) "auto" -}}{{- if .Capabilities.APIVersions.Has "gateway.networking.k8s.io/v1/GatewayClass" -}}{{- if lookup "gateway.networking.k8s.io/v1" "GatewayClass" "" .Values.gateway.className -}}true{{- end -}}{{- end -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding the console/API token. */}}
{{- define "kubeflight.authSecret" -}}
{{- if .Values.auth.existingSecret -}}{{ .Values.auth.existingSecret }}{{- else -}}{{ include "kubeflight.fullname" . }}-auth{{- end -}}
{{- end -}}
