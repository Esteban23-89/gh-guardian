# Modelo de amenazas

## Qué se protege

El servicio mantiene la clave de la GitHub App y los tokens fuera de los procesos cliente. Se confía en el kernel Linux, root, el operador, la cuenta del servicio, el código instalado, OpenSSL y GitHub. Un cliente autorizado puede enviar solicitudes malformadas o intentar usar permisos de otro mandato.

## Controles y límites

- Los sockets Unix separan administración y clientes. El servidor obtiene el UID del kernel y la CLI verifica el UID esperado del servidor antes de enviar datos. Los usuarios del grupo pueden conectarse. Cada acción requiere además un mandato válido. Evita compartir o reciclar UID con mandatos vigentes.
- Con GitHub App, el arranque normal exige un proceso sin privilegios y acceso de clientes por grupo. El UID 0 se rechaza siempre como cliente. La excepción explícita `--allow-same-uid` desactiva la separación para pruebas. Un proceso bajo el UID del servicio puede leer la clave y modificar la auditoría.
- El servicio limita la concurrencia por UID y total, el plazo de lectura y el tamaño de trama. Estas medidas no impiden agotar disco o recursos con muchas solicitudes. Supervisa el registro y el almacén de 8 MiB. Se admiten hasta 1000 mandatos almacenados. En cada alta válida se purgan vencidos sin operaciones en curso y se conservan sus identificadores contra reutilización.
- Cada operación obtiene un token acotado a un repositorio y permisos por acción. El servicio comprueba la respuesta y vuelve a evaluar el mandato antes de nuevas llamadas. Revocar impide nuevos despachos. Una petición ya enviada puede surtir efecto. Crear la rama y escribir el commit son dos operaciones distintas. Un PR puede cambiar después de comprobar su SHA.
- La operación dispone de ocho segundos. El servicio intenta revocar el token y reintenta una vez dentro del plazo disponible. El cierre espera diez segundos por canal. Un corte abrupto, un fallo de transporte o una respuesta de emisión perdida pueden dejar un token activo hasta que expire. Revisa cualquier aviso de revocación y verifica el estado remoto antes de repetir escrituras.
- El registro privado recoge intentos y resultados del backend, altas, revocaciones y rechazos. El UID identifica al solicitante y los UID de destino se registran aparte. Los datos desconocidos se representan con null. Se omiten contenidos, argumentos libres y credenciales. Los nombres y los SHA son metadatos sensibles. El filtro de patrones puede fallar. Una auditoría final fallida no deshace efectos anteriores.
- El filtro local de ramas y rutas no sustituye reglas de protección en GitHub. Impide que la App omita revisiones, limita sus instalaciones y revisa los permisos de Actions y los secretos de CI. Trata el contenido de la rama como código no confiable.
- Python no garantiza borrar secretos de memoria. Restringe volcados, acceso a procesos, copias de seguridad y lectura de la clave. El diseño solo se ha probado en Linux.
