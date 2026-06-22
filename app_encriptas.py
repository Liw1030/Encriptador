import streamlit as st
import csv
import io
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

# --- 1. LÓGICA DE ENCRIPTACIÓN (Traducida de Ruby) ---

LLAVE = 'd568c31adcffc4739fd2ac9c5f21c02210bcaa6d0d8'

def mysql_key(key: str) -> bytes:
    """Genera la llave de 16 bytes mediante XOR, igual que en Ruby."""
    final_key = bytearray(16)
    for i, char in enumerate(key):
        final_key[i % 16] ^= ord(char)
    return bytes(final_key)

def encrypt(text: str, key_bytes: bytes) -> str:
    """Encripta usando AES-128-ECB con PKCS7 padding y devuelve Hex en mayúsculas."""
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(text.encode('utf-8')) + padder.finalize()
    
    cipher = Cipher(algorithms.AES(key_bytes), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded_data) + encryptor.finalize()
    
    return ct.hex().upper()

def decrypt(hex_text: str, key_bytes: bytes) -> str:
    """Desencripta desde Hex usando AES-128-ECB con PKCS7 padding."""
    ct = bytes.fromhex(hex_text)
    cipher = Cipher(algorithms.AES(key_bytes), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ct) + decryptor.finalize()
    
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()
    
    return data.decode('utf-8')

def procesar_valor(valor: str, accion: str) -> str:
    """Aplica la lógica de H...4 y encripta/desencripta."""
    valor = valor.strip()
    key_bytes = mysql_key(LLAVE)
    
    try:
        if accion == "Encriptar" and valor:
            # Agrega H y 4 como en el script de Ruby
            return encrypt(f"H{valor}4", key_bytes)
            
        elif accion == "Desencriptar" and len(valor) >= 32:
            resultado = decrypt(valor, key_bytes)
            # Quita la H (índice 0) y el 4 (último índice)
            return resultado[1:-1] 
    except Exception:
        # En caso de error (ej. llave incorrecta o dato corrupto), devuelve el original
        pass
        
    return valor

# --- 2. INTERFAZ WEB (Streamlit) ---

st.set_page_config(page_title="Herramienta CSV", page_icon="🔐")
st.title("Procesador de Archivos CSV 🔐")

# Configuraciones en la barra lateral (o principal)
accion = st.radio("Acción a realizar:", ("Desencriptar", "Encriptar"))
columna = st.number_input("Número de columna a procesar (inicia en 0):", min_value=0, value=0, step=1)
encabezado = st.checkbox("El archivo tiene encabezado (saltar fila 1)", value=True)

# Subida del archivo
archivo_subido = st.file_uploader("Sube tu archivo CSV aquí", type=["csv"])

if archivo_subido is not None:
    if st.button(f"Procesar y {accion}"):
        # Leer el archivo subido
        contenido_texto = archivo_subido.getvalue().decode("utf-8")
        lector_csv = csv.reader(io.StringIO(contenido_texto))
        
        # Preparar la escritura en memoria
        salida_csv = io.StringIO()
        escritor_csv = csv.writer(salida_csv)
        
        # Procesar fila por fila
        for numero_fila, row in enumerate(lector_csv):
            if not row:
                continue
                
            # Saltar el encabezado si aplica (numero_fila == 0 es la primera fila en Python)
            if encabezado and numero_fila == 0:
                escritor_csv.writerow(row)
                continue
                
            # Validar que la columna exista en la fila actual
            if columna < len(row):
                row[columna] = procesar_valor(row[columna], accion)
                
            escritor_csv.writerow(row)
            
        st.success("¡Proceso terminado con éxito! ✅")
        
        # Botón para descargar
        st.download_button(
            label="Descargar Archivo Procesado",
            data=salida_csv.getvalue(),
            file_name=f"procesado_{archivo_subido.name}",
            mime="text/csv"
        )