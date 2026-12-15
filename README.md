# Chaos Resilience Platform

Analiza vulnerabilidades con un LLM que corre en tu propio clúster. Trivy escanea una imagen, el programa agrupa los hallazgos por paquete y el modelo propone la causa raíz. Ningún resultado sale a un servicio externo de IA.

```mermaid
flowchart LR
    C[CronJob en K3s] --> T[Trivy]
    T -->|reporte JSON| R[rca.py]
    R -->|datos agrupados| O[Ollama con qwen2.5:3b]
    O -->|causa, impacto y acción| R
    R --> L[Informe en los logs]
```

## Por qué agrupa por paquete

Veinte CVE pueden venir de una sola biblioteca desactualizada. Agruparlas muestra qué hay que actualizar y reduce lo que debe leer un modelo pequeño que corre solo con CPU.

## Prueba rápida, sin Kubernetes

Necesitas Python 3 y [Ollama](https://ollama.com).

```bash
ollama pull qwen2.5:3b
python rca.py ejemplos/reporte.json
```

Con una imagen real:

```bash
trivy image --scanners vuln --format json --output reporte.json nginx:1.25
python rca.py reporte.json --top 5
```

## En K3s

```bash
kubectl apply -k .
kubectl -n chaos-resilience rollout status deployment/ollama
kubectl -n chaos-resilience exec deployment/ollama -- ollama pull qwen2.5:3b

# Lanza un análisis sin esperar al horario
kubectl -n chaos-resilience create job prueba --from=cronjob/analisis
kubectl -n chaos-resilience wait --for=condition=complete job/prueba --timeout=20m
kubectl -n chaos-resilience logs job/prueba -c rca
```

## Pruebas

```bash
python -m unittest
```

## Límites

- Un modelo de 3B puede equivocarse. El informe separa los datos de Trivy del texto generado.
- Solo sugiere acciones: no modifica el clúster.

## Próximos pasos

- [ ] Guardar el historial de informes
- [ ] Analizar todas las imágenes del clúster
- [ ] Experimentos de caos controlados
- [ ] Medir la calidad del análisis contra casos revisados a mano

## Autor

Emprowler
