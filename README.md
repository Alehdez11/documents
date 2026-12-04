# IDVision — adelanto 0.1 (standard)
No es un pipeline completo ni listo para producción. No contiene datos corporativos reales. SQL no ejecutado en BigQuery.

## Uso
1. Crear datasets raw, staging, reference y bu_frd de desarrollo en la misma ubicación. Sustituir PROJECT_ID en SQL. No usar tablas productivas.
2. Ejecutar 00_tables.sql. Cargar DCI con esquema explícito STRING, delimitador pipe, sin encabezado, usando el orden del DDL (verificar contra archivo R original). El catálogo ZIP se carga con python/load_reference.py --project PROYECTO --location REGION --file RUTA (requiere autenticación y permisos; reemplaza la referencia RAW completa). Ejecutar 01_zip_reference.sql.
3. Ejecutar 02_prepare.sql con parámetros DATE start_date y end_date. Sobrescribe staging de desarrollo y genera IDs de fila para ese lote; no son persistentes entre ejecuciones. La selección por fecha de evento es una propuesta y no equivale necesariamente a la selección histórica por archivo. Auditar fechas inválidas y fuera de periodo por separado.
4. DETENER: falta implementar el parser exacto y las correcciones previas PO BOX/RR/HC de líneas 578–590. addresses_parsed debe conservar row_id y entregar STREET (match completo), STREET_PARSED, ADDR_NUM, UNIT_NUM. No usar un parser aproximado como producción. Para pruebas aisladas puede cargarse un fixture sintético con esos campos. Luego ejecutar 03_matchkeys_preview.sql y 04_output_preview.sql. No se inserta automáticamente en destino final.
5. Comparar contra resultados legacy, incluyendo cardinalidad, espacios, sentinel -9999, timestamps, formatos y duplicados. Validar todas las longitudes VARCHAR. No usar producción hasta aprobación.

## Bloqueos
- Falta template alternate3 (fuera de alcance).
- Verificar catálogo completo de sufijos y nombres de columnas con fuentes de texto; diferencias _mg.r vs .r y rutas 2017/2019/2020.
- Parsing ICU/PCRE no compatible directamente con RE2; evaluar Python regex o ICU en entorno aprobado, con pruebas de equivalencia. No se incluye un parser falso.
- Verificar reglas de limpieza de NULL/NA, delimitador y quoting de salida, zona horaria Spark, ZIP duplicados, longitudes, consumidores, y comportamiento de PO BOX/RR/HC.
- El SQL de claves es una traducción preliminar con supuestos de entradas ASCII, use_null_value=true y use_input_fields_if_available=true; requiere validación con R. No incluye PHONE_MATCHKEY (no forma parte de salida estándar).
- No se ha ejecutado BigQuery ni se ha verificado rendimiento. Los tests locales solo cubren helpers y bloqueo del parser.

## Pruebas locales
python -m unittest discover -s tests -v
