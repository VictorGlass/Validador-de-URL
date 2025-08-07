import re                            # Importaremos la libreria de expresiones regulares.
import urllib.parse                  # Para poder analizar (parsear) partes de una URL.


# ----------------------------------------
# Función para verificar si una URL tiene un formato válido
# ----------------------------------------

def es_url_valida(url):

    # Patron regex para poder validar la estructura basica de una URL.

    patron = re.compile(
        r'^(https?://)?'            # Protocolo opcional (http o https).
        r'([a-zA-Z0-9.-]+)'         # Nombre del dominio.
        r'(\.[a-zA-Z]{2,})'         # Extension del dominio.
        r'(/[^\s]*)?$'              # Ruta opcional.
    )

    # Devolvera True si la URL coincide con el patron

    return re.match(patron, url) is not None


# ----------------------------------------
# Función para poder detectar los elementos sospechosos en la URL
# ----------------------------------------

def contiene_elementos_maliciosos(url):

    # Lista de los patrones sospechosos mas comunes en URLs maliciosas.

    sospechosos = [
        r'@',                                          # El simbolo '@' puede usarse para redirigir.
        r'//.*//',                                     # Doble slash anormal en medio de la URL.
        r'base64',                                     # Uso de tecto codificado.
        r'\.zip$',                                     # URLs que terminan en .zip
        r'free|bonus|win|login|verify|update|secure',  # Palabras comunes en ataques de phishing.
    ]

    # Retornara True si alguno de los patrones anteriores aparece en la URL (ignorando mayusculas)

    return any(re.search(p, url, re.IGNORECASE) for p in sospechosos)


# ----------------------------------------
# Función principal que analiza la URL que se ingresara
# ----------------------------------------

def analizar_url(url):
    print(f"\n Analizando: {url}")

    # Paso 1: Verificaremos si la URL tiene formato valido.

    if not es_url_valida(url):
        return " La URL no es valida"
    
    # Paso 2: Verificaremos si contiene palabras o simbolos sospechosos.

    if contiene_elementos_maliciosos(url):
        return " Esta URL contiene elementos sospechosos. Una posible amenaza."
    
    # Paso 3: Verificaremos si hay muchos subdominios (es tecnica comun para engañar a los usuarios).

    parsed = urllib.parse.urlparse(url)             # Divide la URL en partes: protocolo, dominio, ruta, etc.

    if parsed.netloc.count('.') > 2:                # Si el dominio tiene mas de 2 puntos, podria ser sospechosa.

        return " Subdominios multiples destacados. Es ua posible tenica de evasion".count
    
    # Si pasa todas las pruebas antriores, se considera una URL legitima.
    return " La URL parece legitima"


# ----------------------------------------
# Bloque principal del programa
# ----------------------------------------

if __name__ == "__main__":

    # Titulo del Programa.

    print(" Validador de URLs maliciiosas\n")

    # Solicitaremos al usuario que ingrese una URL.

    url = input(" Ingrese una URL para proceder a analizar: ").strip()

    # Analizaremos la URL y guardaremos el resultado.
    
    resultado = analizar_url(url)

    # Mostraremos el resultado del analisis realizado.

    print(f"\n Resultado: {resultado}\n")