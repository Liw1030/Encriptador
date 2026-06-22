import streamlit as st
import pandas as pd
import io
import binascii
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# --- CONFIGURACIÓN DE PÁGINA ---
st.set_page_config(page_title="Crypto Toolbox", page_icon="🔐", layout="wide")

# --- FUNCIONES DE ENCRIPTACIÓN DE MYSQL ---
LLAVE = 'd568c31adcffc4739fd2ac9c5f21c02210bcaa6d0d8'

def mysql_key(key_str):
    final_key = bytearray(16)
    for i, b in enumerate(key_str.encode('utf-8')):
        final_key[i % 16] ^= b
    return bytes(final_key)

def mysql_encrypt(text, key_str):
    cipher = AES.new(mysql_key(key_str), AES.MODE_ECB)
    return cipher.encrypt(pad(text.encode('utf-8'), AES.block_size))

def mysql_decrypt(ciphertext, key_str):
    cipher = AES.new(mysql_key(key_str), AES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode('utf-8')

def procesar_valor(valor, accion_code):
    """Procesa una celda/string individual de forma segura"""
    if pd.isna(valor) or valor == "" or str(valor).lower() == 'nan':
        return valor
    
    valor_str = str(valor).strip()
    try:
        if accion_code == "enc":
            texto_a_encriptar = f"H{valor_str}4"
            encrypted_bytes = mysql_encrypt(texto_a_encriptar, LLAVE)
            return binascii.hexlify(encrypted_bytes).decode('utf-8').upper()
        elif accion_code == "dec" and len(valor_str) >= 32:
            encrypted_bytes = binascii.unhexlify(valor_str)
            resultado = mysql_decrypt(encrypted_bytes, LLAVE)
            return resultado[1:-1]
    except Exception:
        return valor # Si falla, devuelve el original para no romper el archivo
    return valor

# --- INTERFAZ GRÁFICA (STREAMLIT) ---
st.title("🔐 Panel de Encriptación y Desencriptación")
st.markdown("Carga archivos completos o procesa líneas de texto individuales al instante.")

# Crear las dos pestañas
tab1, tab2 = st.tabs(["📁 Procesar Archivos (CSV, Excel, TXT)", "✍️ Procesar Línea Única"])

# ==========================================
# PESTAÑA 1: PROCESAR ARCHIVOS
# ==========================================
with tab1:
    st.header("Carga y conversión de archivos")
    
    # Selector de archivos soportando múltiples formatos
    uploaded_file = st.file_uploader(
        "Sube tu archivo", 
        type=["csv", "xlsx", "txt"], 
        key="file_uploader"
    )
    
    if uploaded_file is not None:
        # Configurar opciones del archivo
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            accion = st.radio("Acción:", ["Desencriptar", "Encriptar"], key="file_action")
            accion_code = "enc" if accion == "Encriptar" else "dec"
        with c2:
            tiene_encabezado = st.radio("¿Tiene encabezados?", ["Sí", "No"], key="file_header")
            header_value = 0 if tiene_encabezado == "Sí" else None
        with c3:
            formato_descarga = st.selectbox(
                "Formato de descarga:", 
                [".csv", ".xlsx", ".txt"], 
                key="file_format"
            )
        
        # Leer el archivo dinámicamente usando Pandas
        try:
            nombre_archivo = uploaded_file.name
            if nombre_archivo.endswith('.xlsx'):
                df = pd.read_excel(uploaded_file, header=header_value, dtype=str)
            elif nombre_archivo.endswith('.txt'):
                # Asumimos tabulación o coma para archivos de texto plano
                df = pd.read_csv(uploaded_file, header=header_value, sep=None, engine='python', dtype=str)
            else:
                df = pd.read_csv(uploaded_file, header=header_value, dtype=str)
            
            # Llenar vacíos con strings vacíos para evitar errores
            df = df.fillna('')
            
            # Con c4 seleccionamos las columnas (Permite MULTI-SELECCIÓN)
            with c4:
                opciones_columnas = df.columns.tolist()
                columnas_seleccionadas = st.multiselect(
                    "Columnas a procesar:",
                    options=opciones_columnas,
                    default=[opciones_columnas[0]] if opciones_columnas else []
                )
            
            st.write("### Vista previa del archivo cargado:")
            st.dataframe(df.head(5))
            
            if st.button("🚀 Procesar Archivo Completo"):
                with st.spinner("Procesando datos..."):
                    # Aplicar la función a las columnas seleccionadas
                    for col in columnas_seleccionadas:
                        df[col] = df[col].apply(lambda x: procesar_valor(x, accion_code))
                
                st.success("¡Archivo procesado con éxito! Vista previa del resultado:")
                st.dataframe(df.head(5))
                
                # Preparar la descarga según el formato elegido
                include_header = True if tiene_encabezado == "Sí" else False
                
                if formato_descarga == ".csv":
                    output_data = df.to_csv(index=False, header=include_header).encode('utf-8')
                    mime_type = "text/csv"
                elif formato_descarga == ".txt":
                    # El formato .txt lo exportamos separado por tabulaciones (puedes cambiar sep al gusto)
                    output_data = df.to_csv(index=False, sep='\t', header=include_header).encode('utf-8')
                    mime_type = "text/plain"
                elif formato_descarga == ".xlsx":
                    buffer = io.BytesIO()
                    with pd.ExcelWriter(buffer, engine='openpyxl') as writer:
                        df.to_excel(writer, index=False, header=include_header)
                    output_data = buffer.getvalue()
                    mime_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                
                # Botón de descarga descargable de inmediato
                st.download_button(
                    label=f"⬇️ Descargar resultado en {formato_descarga}",
                    data=output_data,
                    file_name=f"procesado_{nombre_archivo.split('.')[0]}{formato_descarga}",
                    mime=mime_type
                )
                
        except Exception as e:
            st.error(f"Error al leer el archivo: {e}. Asegúrate de que el formato sea correcto.")

# ==========================================
# PESTAÑA 2: PROCESAR LÍNEA ÚNICA
# ==========================================
with tab2:
    st.header("⚡ Procesamiento Rápido (Texto Único)")
    st.markdown("Pega un solo dato aquí abajo para encriptarlo o desencriptarlo inmediatamente sin archivos.")
    
    col_input, col_opt = st.columns([2, 1])
    
    with col_opt:
        accion_rapida = st.radio("Acción rápida:", ["Desencriptar", "Encriptar"], key="quick_action")
        accion_rapida_code = "enc" if accion_rapida == "Encriptar" else "dec"
        
    with col_input:
        texto_usuario = st.text_input("Introduce el texto o código aquí:", placeholder="Ej: MiDatoOTexto o un Hexadecimal de 32+ caracteres")
    
    if texto_usuario:
        resultado_rapido = procesar_valor(texto_usuario, accion_rapida_code)
        
        st.write("### Resultado:")
        if resultado_rapido != texto_usuario:
            st.success(f"Operación exitosa:")
            # Esto genera un cuadro de código con un botón "copiar" automático integrado por Streamlit
            st.code(resultado_rapido, language="text")
        else:
            st.warning("El resultado es idéntico al original. Verifica si la acción seleccionada es correcta para el tipo de texto ingresado o si cumple los requisitos de longitud.")
