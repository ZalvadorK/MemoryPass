# MemoryPass

Aplicación sencilla que permite guardar y administrar contraseñas utilizando cifrado local con AES-GCM y almacenamiento en localStorage. Funciona completamente offline sin usar servidores ni enviar datos a internet.

## Características
- Guardar contraseñas protegidas con contraseña maestra
- Mostrar / ocultar contraseñas individuales
- Edición de entradas
- Exportación e importación cifrada
- Verificación de integridad
- Funciona 100% offline (navegador)
- No requiere backend ni base de datos externa
- Cifrado AES-GCM con salt y IV
- Verificación de integridad de contraseñas
- Exportación y importación cifradas

## Instalación
1. Clona o descarga este repositorio.
2. Abre el archivo `src/index.html` en tu navegador.

## Uso
1. Al iniciar, establece una contraseña maestra segura.
2. Agrega nuevas credenciales: servicio, usuario, contraseña.
3. Haz clic en "Guardar".
4. Puedes mostrar/ocultar contraseñas individualmente.
5. Para respaldo o traslado: exporta la bóveda cifrada.
6. Para importar: usa la misma contraseña maestra original.

## Estructura del proyecto
MemoryPass/
│
├── src/
│   ├── app.js            # Lógica principal (cifrado, almacenamiento, UI)
│   ├── index.html        # Interfaz principal de la aplicación
│   └── style.css         # Estilos visuales del proyecto
│
├── README.md             # Documentación principal del proyecto
└── LICENSE               # Licencia del software libre (MIT por defecto)

## Licencia
Este proyecto está bajo la Licencia MIT. Consulta el archivo `LICENSE` para obtener más información.

## Requisitos
- Navegador compatible con JavaScript (Chrome, Firefox, Safari, Edge, etc.)
- Almacenamiento local (localStorage) disponible en el navegador

## Contribuciones
¡Te invito a contribuir a este proyecto! Si tienes alguna idea, mejora de seguridad, sugerencia de UI o funcionalidad, abre un issue o envía un pull request.
