{{- define "asd.name" -}}{{ .Release.Name }}-agentv-dashboard{{- end -}}
{{- define "asd.labels" -}}
app.kubernetes.io/name: agentv-dashboard
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "asd.selector" -}}
app.kubernetes.io/name: agentv-dashboard
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "asd.secret" -}}{{ default (include "asd.name" .) .Values.existingSecret }}{{- end -}}
