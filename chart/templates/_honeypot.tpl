{{/*
Definition of the honeypot with the settings of the experiment, and its image.
A definition in honeypots/NAME.yaml has: image (images.yaml has those of this repository), user, tcpPorts, ports, args, env, files,
content (directory that the experiment must fill), writable, collect, check, resources.
The image has a digest, and the resources have a limit for cpu, memory and ephemeral-storage, also after the changes of an experiment.
*/}}
{{- define "honeypot" -}}
{{- $path := printf "honeypots/%s.yaml" .Values.honeypot }}
{{- $text := .Files.Get $path }}
{{- if not $text }}
{{- $names := list }}
{{- range $file, $_ := .Files.Glob "honeypots/*.yaml" }}{{ $names = append $names (base $file | trimSuffix ".yaml") }}{{ end }}
{{- fail (printf "no honeypot has the name %q. This chart has: %s" .Values.honeypot (join ", " $names)) }}
{{- end }}
{{- $definition := fromYaml $text }}
{{- $settings := deepCopy (.Values.settings | default dict) }}
{{- $directory := $definition.content }}
{{- if and $directory (not $settings.content) }}
{{- fail (printf "the honeypot %s needs settings.content: the name of a Secret with the files for %s" .Values.honeypot $directory) }}
{{- end }}
{{- if and $settings.content (not $directory) }}
{{- fail (printf "the honeypot %s takes no content" .Values.honeypot) }}
{{- end }}
{{- $result := mergeOverwrite $definition (omit $settings "content") }}
{{- if $directory }}{{ $_ := set $result "content" (dict "secret" $settings.content "directory" $directory) }}{{ end }}
{{- if not $result.image }}
{{- $image := get (.Files.Get "images.yaml" | fromYaml) .Values.honeypot }}
{{- if not $image }}
{{- fail (printf "this chart has no image of the honeypot %s: use the chart of a release, or set settings.image" .Values.honeypot) }}
{{- end }}
{{- $_ := set $result "image" $image }}
{{- end }}
{{- if not (regexMatch "@sha256:[0-9a-f]{64}$" (toString $result.image)) }}
{{- fail (printf "the image of the honeypot %s has no digest: %v" .Values.honeypot $result.image) }}
{{- end }}
{{- with $result.check }}
{{- if not .command }}
{{- fail (printf "the check of the honeypot %s has no command: set check.command" $.Values.honeypot) }}
{{- end }}
{{- end }}
{{- $limits := ($result.resources | default dict).limits | default dict }}
{{- range $limit := list "cpu" "memory" "ephemeral-storage" }}
{{- if not (get $limits $limit) }}
{{- fail (printf "the honeypot %s has no limit for %s: set resources.limits" $.Values.honeypot $limit) }}
{{- end }}
{{- end }}
{{- toYaml $result }}
{{- end }}

{{/* Name of an object for a directory of the honeypot */}}
{{- define "directory" -}}{{ sha256sum . | trunc 8 }}{{- end }}
