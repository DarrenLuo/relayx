{{/*
Expand the name of the chart.
*/}}
{{- define "relayx.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "relayx.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Service account used by Core and Replicant pods.
*/}}
{{- define "relayx.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "relayx.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Plaintext listeners default off when clients must present certificates. */}}
{{- define "relayx.plaintextMqttEnabled" -}}
{{- $mqtt := .Values.listeners.plaintextMqtt -}}
{{- if or (eq $mqtt true) (and (kindIs "invalid" $mqtt) (not (and .Values.tls.enabled .Values.tls.clientMtls))) -}}
true
{{- end -}}
{{- end -}}

{{- define "relayx.plaintextWsEnabled" -}}
{{- $ws := .Values.listeners.plaintextWs -}}
{{- if or (eq $ws true) (and (kindIs "invalid" $ws) (not (and .Values.tls.enabled .Values.tls.clientMtls))) -}}
true
{{- end -}}
{{- end -}}

{{/* Only TCP gateways contribute ports to the MQTT Service. */}}
{{- define "relayx.requireTcpListener" -}}
{{- $gw := .Values.config.gateways -}}
{{- if not (or (include "relayx.plaintextMqttEnabled" .) (include "relayx.plaintextWsEnabled" .) .Values.tls.enabled
    $gw.stomp.enabled $gw.jt808.enabled $gw.exproto.enabled $gw.gbt32960.enabled $gw.ocpp.enabled $gw.nats.enabled) -}}
{{- fail "The MQTT Service requires at least one TCP port. Enable listeners.plaintextMqtt, listeners.plaintextWs, tls.enabled or a TCP gateway." -}}
{{- end -}}
{{- end -}}

{{/*
Gateway ports referenced by the MQTT and UDP Services.
*/}}
{{- define "relayx.gatewayContainerPorts" -}}
{{- $udp := list "quic" "mqttsn" "coap" "lwm2m" -}}
{{- $tcp := list "stomp" "jt808" "exproto" "gbt32960" "ocpp" "nats" -}}
{{- range $name := concat $udp $tcp -}}
{{- $gateway := index $.Values.config.gateways $name -}}
{{- if $gateway.enabled }}
- name: {{ $name }}
  containerPort: {{ $gateway.port }}
  protocol: {{ ternary "UDP" "TCP" (has $name $udp) }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
Headless service name for Core Raft & cluster peer DNS discovery.
*/}}
{{- define "relayx.headlessServiceName" -}}
{{- printf "%s-headless" (include "relayx.fullname" .) -}}
{{- end -}}

{{/*
Use the supplied dashboard Secret or the one managed by this release.
*/}}
{{- define "relayx.dashboardAuthSecretName" -}}
{{- default (printf "%s-dashboard-auth" (include "relayx.fullname" .)) .Values.config.dashboard.existingAuthSecret -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "relayx.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "relayx.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Selector labels.
*/}}
{{- define "relayx.selectorLabels" -}}
app.kubernetes.io/name: {{ include "relayx.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Generate comma-separated seed addresses for all Core StatefulSet pods.
*/}}
{{- define "relayx.coreSeedsToml" -}}
{{- $full := include "relayx.fullname" . -}}
{{- $headless := include "relayx.headlessServiceName" . -}}
{{- $ns := .Release.Namespace -}}
{{- $port := .Values.cluster.port -}}
{{- $replicas := int .Values.core.replicas -}}
{{- $list := list -}}
{{- range $i := until $replicas -}}
{{- $list = append $list (printf "\"%s-core-%d.%s.%s.svc.cluster.local:%v\"" $full $i $headless $ns $port) -}}
{{- end -}}
[{{ join ", " $list }}]
{{- end -}}

{{/*
Generate Raft core_voters array matching pod node_ids.
*/}}
{{- define "relayx.coreVotersToml" -}}
{{- $full := include "relayx.fullname" . -}}
{{- $headless := include "relayx.headlessServiceName" . -}}
{{- $ns := .Release.Namespace -}}
{{- $replicas := int .Values.core.replicas -}}
{{- $list := list -}}
{{- range $i := until $replicas -}}
{{- $list = append $list (printf "\"relayx@%s-core-%d.%s.%s.svc.cluster.local\"" $full $i $headless $ns) -}}
{{- end -}}
[{{ join ", " $list }}]
{{- end -}}
