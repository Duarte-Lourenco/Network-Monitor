"""app.py - Monitor de Rede Windows Confiável

Captura pacotes em tempo real usando Scapy, com contadores e gráficos atualizados no Streamlit a cada 0,5 segundos.
Inclui gráficos temporais por protocolo.
Permite selecionar a interface de rede e protocolos a monitorar.
Inclui logs detalhados dos pacotes capturados.
"""

import multiprocessing
from collections import Counter
import pandas as pd
import plotly.express as px
import time

import streamlit as st
from scapy.all import sniff, TCP, UDP, ICMP, get_if_list

# ----------------------------
# CONFIGURAÇÃO
# ----------------------------
UPDATE_INTERVAL = 0.5  # segundos

# ----------------------------
# FUNÇÃO DE CAPTURA (PROCESSO SEPARADO)
# ----------------------------
def capture_packets(queue, iface_name):
    counter = Counter()
    # Receber filtros do processo principal
    import os
    import json
    filter_path = f"filters_{os.getpid()}.json"
    if os.path.exists(filter_path):
        with open(filter_path, "r") as f:
            filters = json.load(f)
    else:
        filters = {}

    def match_filters(pkt):
        # IP
        src_ip = getattr(pkt, 'src', None)
        dst_ip = getattr(pkt, 'dst', None)
        # Portas
        sport = getattr(pkt, 'sport', None)
        dport = getattr(pkt, 'dport', None)
        # Filtros
        if filters.get('src_ip') and src_ip != filters['src_ip']:
            return False
        if filters.get('dst_ip') and dst_ip != filters['dst_ip']:
            return False
        if filters.get('src_port') and str(sport) != str(filters['src_port']):
            return False
        if filters.get('dst_port') and str(dport) != str(filters['dst_port']):
            return False
        return True

    def process(pkt):
        if not match_filters(pkt):
            return
        if ICMP in pkt:
            counter['ICMP'] += 1
            proto = 'ICMP'
        elif TCP in pkt:
            counter['TCP'] += 1
            proto = 'TCP'
        elif UDP in pkt:
            counter['UDP'] += 1
            proto = 'UDP'
        else:
            counter['OUTROS'] += 1
            proto = 'OUTROS'
        counter['TOTAL'] += 1

        # Enviar contadores + pacote original para logs
        queue.put({'counter': counter.copy(), 'pkt_obj': pkt})
    sniff(iface=iface_name, prn=process, store=False)

# ----------------------------
# STREAMLIT
# ----------------------------
# Configuração da página
st.set_page_config(
    page_title="Monitor de Rede",
    page_icon="🌐",
    layout="wide",  # ou "centered"
    initial_sidebar_state="expanded"
)

st.title("🌐 Monitor de Rede")

# CSS personalizado
st.markdown("""
<style>
    .main > div {
        padding-top: 2rem;
    }
    .metric-container {
        background-color: #f0f2f6;
        border-radius: 10px;
        padding: 15px;
        margin: 10px 0;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    .stButton > button {
        background-color: #4CAF50;
        color: white;
        border-radius: 20px;
        border: none;
        padding: 0.5rem 1rem;
        font-weight: bold;
    }
    .stButton > button:hover {
        background-color: #45a049;
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(0,0,0,0.2);
    }
    .sidebar .sidebar-content {
        background-color: #f8f9fa;
    }
    h1, h2, h3 {
        color: #1f77b4;
    }
    .stSelectbox > label {
        color: #2c3e50;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

# Contadores e estado
if 'packet_counter' not in st.session_state:
    st.session_state.packet_counter = Counter()
    st.session_state.capture_process = None
    st.session_state.queue = multiprocessing.Queue()
if 'history' not in st.session_state:
    st.session_state.history = []
if 'packet_logs' not in st.session_state:
    st.session_state.packet_logs = []

# ----------------------------
# SIDEBAR PARA CONTROLES
# ----------------------------
with st.sidebar:
    st.header("⚙️ Configurações")
    
    # SELEÇÃO DE INTERFACE
    st.subheader("🌐 Interface de Rede")
    interfaces = get_if_list()
    iface_name = st.selectbox("Escolha a interface:", interfaces)
    
    # SELEÇÃO DE PROTOCOLOS
    st.subheader("📋 Protocolos a Monitorar")
    protocols_to_monitor = []
    
    col_tcp, col_udp = st.columns(2)
    with col_tcp:
        if st.checkbox("🔗 TCP", value=True):
            protocols_to_monitor.append("TCP")
    with col_udp:
        if st.checkbox("📡 UDP", value=True):
            protocols_to_monitor.append("UDP")
    
    col_icmp, col_outros = st.columns(2)
    with col_icmp:
        if st.checkbox("📶 ICMP", value=True):
            protocols_to_monitor.append("ICMP")
    with col_outros:
        if st.checkbox("🔍 OUTROS", value=True):
            protocols_to_monitor.append("OUTROS")

    # FILTROS AVANÇADOS
    st.markdown("---")
    st.subheader("🔍 Filtros Avançados")
    
    with st.expander("📍 Endereços IP"):
        src_ip = st.text_input("IP de Origem", "", placeholder="Ex: 192.168.1.1")
        dst_ip = st.text_input("IP de Destino", "", placeholder="Ex: 8.8.8.8")
    
    with st.expander("🚪 Portas"):
        src_port = st.text_input("Porta de Origem", "", placeholder="Ex: 80")
        dst_port = st.text_input("Porta de Destino", "", placeholder="Ex: 443")
    
    with st.expander("🏷️ Endereços MAC"):
        src_mac = st.text_input("MAC de Origem", "", placeholder="Ex: AA:BB:CC:DD:EE:FF")
        dst_mac = st.text_input("MAC de Destino", "", placeholder="Ex: 11:22:33:44:55:66")

# ----------------------------
# CONTROLES DE CAPTURA
# ----------------------------
st.markdown("### 🎯 Controle de Captura")

# Status da captura
if st.session_state.capture_process is not None and st.session_state.capture_process.is_alive():
    st.success("🟢 Captura em andamento...")
    status_text = "Capturando pacotes em tempo real"
else:
    st.info("🔴 Captura parada")
    status_text = "Pronto para iniciar captura"

st.markdown(f"**Status:** {status_text}")

col_start, col_stop = st.columns(2)

if st.session_state.capture_process is None or not st.session_state.capture_process.is_alive():
    with col_start:
        if st.button("🚀 Iniciar Captura", type="primary", use_container_width=True):
            # Reset histórico, contadores e logs
            st.session_state.packet_counter = Counter()
            st.session_state.history = []
            st.session_state.packet_logs = []

            # Limpa a fila antiga
            while not st.session_state.queue.empty():
                st.session_state.queue.get()

            # Salvar filtros em arquivo temporário para o processo filho
            import os, json
            filters = {}
            if src_ip.strip():
                filters['src_ip'] = src_ip.strip()
            if dst_ip.strip():
                filters['dst_ip'] = dst_ip.strip()
            if src_port.strip():
                filters['src_port'] = src_port.strip()
            if dst_port.strip():
                filters['dst_port'] = dst_port.strip()
            if src_mac.strip():
                filters['src_mac'] = src_mac.strip().lower()
            if dst_mac.strip():
                filters['dst_mac'] = dst_mac.strip().lower()
            filter_path = f"filters_{os.getpid()+1}.json"  # +1: processo filho geralmente pega esse pid
            with open(filter_path, "w") as f:
                json.dump(filters, f)

            st.session_state.capture_process = multiprocessing.Process(
                target=capture_packets,
                args=(st.session_state.queue, iface_name),
                daemon=True
            )
            st.session_state.capture_process.start()
            st.rerun()
else:
    with col_stop:
        if st.button("🛑 Parar Captura", type="secondary", use_container_width=True):
            st.session_state.capture_process.terminate()
            st.session_state.capture_process = None
            st.rerun()

st.markdown("---")

# ----------------------------
# FUNÇÃO PARA RENDERIZAR DADOS
# ----------------------------
def render_data_display(df_logs, protocols_to_monitor, is_realtime=True, iteration_id=None):
    """Função para renderizar métricas, gráficos e logs"""
    # Sufixo único para chaves baseado no modo e timestamp
    base_suffix = "realtime" if is_realtime else "static"
    
    # Adicionar ID único para evitar duplicatas
    if iteration_id is not None:
        suffix = f"{base_suffix}_{iteration_id}"
    else:
        # Para modo estático, usar timestamp atual
        suffix = f"{base_suffix}_{int(time.time() * 1000)}"
    
    # Métricas em cards
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.markdown(
            f"""
            <div class="metric-container">
                <h3 style="color: #1f77b4; text-align: center; margin-bottom: 10px;">📊 Total</h3>
                <h2 style="text-align: center; color: #2c3e50; margin: 0;">{len(df_logs)}</h2>
            </div>
            """, unsafe_allow_html=True
        )
    
    for i, proto in enumerate(protocols_to_monitor[:4]):
        count = df_logs[df_logs["Protocolo"] == proto].shape[0] if not df_logs.empty else 0
        icons = {"TCP": "🔗", "UDP": "📡", "ICMP": "📶", "OUTROS": "🔍"}
        colors = {"TCP": "#FF6B6B", "UDP": "#4ECDC4", "ICMP": "#45B7D1", "OUTROS": "#96CEB4"}
        
        with [col2, col3, col4, col5][i]:
            st.markdown(
                f"""
                <div class="metric-container">
                    <h3 style="color: {colors.get(proto, '#1f77b4')}; text-align: center; margin-bottom: 10px;">{icons.get(proto, '📦')} {proto}</h3>
                    <h2 style="text-align: center; color: #2c3e50; margin: 0;">{count}</h2>
                </div>
                """, unsafe_allow_html=True
            )

    if not df_logs.empty:
        # Gráfico de barras
        st.markdown("### 📊 Análise por Protocolo")
        data_bar = pd.DataFrame({
            'Protocolo': protocols_to_monitor,
            'Pacotes': [df_logs[df_logs["Protocolo"] == proto].shape[0] for proto in protocols_to_monitor]
        })
        
        color_map = {"TCP": "#FF6B6B", "UDP": "#4ECDC4", "ICMP": "#45B7D1", "OUTROS": "#96CEB4"}
        
        fig_bar = px.bar(
            data_bar, 
            x="Protocolo", 
            y="Pacotes", 
            color="Protocolo",
            color_discrete_map=color_map,
            title="📈 Distribuição de Pacotes por Protocolo"
        )
        fig_bar.update_layout(
            title_font_size=18,
            title_x=0.5,
            showlegend=False,
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
        )
        fig_bar.update_traces(
            texttemplate='%{y}', 
            textposition='outside',
            hovertemplate='<b>%{x}</b><br>Pacotes: %{y}<extra></extra>'
        )
        st.plotly_chart(fig_bar, use_container_width=True, key=f"bar_chart_{suffix}")

        # Gráfico temporal
        st.markdown("### 📈 Evolução Temporal")
        df_logs_sorted = df_logs.sort_values("Tempo")
        df_logs_sorted["Tempo"] = pd.to_datetime(df_logs_sorted["Tempo"], unit="s")
        df_logs_sorted["Tempo"] = (df_logs_sorted["Tempo"] - df_logs_sorted["Tempo"].iloc[0]).dt.total_seconds()
        for proto in protocols_to_monitor:
            df_logs_sorted[proto] = (df_logs_sorted["Protocolo"] == proto).astype(int).cumsum()
        
        fig_line = px.line(
            df_logs_sorted, 
            x="Tempo", 
            y=protocols_to_monitor, 
            title="📊 Evolução Cumulativa de Pacotes por Protocolo",
            color_discrete_map=color_map
        )
        fig_line.update_layout(
            title_font_size=18,
            title_x=0.5,
            xaxis_title="Tempo (segundos)",
            yaxis_title="Número de Pacotes",
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            hovermode='x unified'
        )
        fig_line.update_traces(line=dict(width=3))
        st.plotly_chart(fig_line, use_container_width=True, key=f"line_chart_{suffix}")

    # Logs detalhados
    if not df_logs.empty:
        st.markdown("### 📋 Logs Detalhados de Pacotes")
        df_logs_show = df_logs.copy()
        df_logs_show["Tempo"] = pd.to_datetime(df_logs_show["Tempo"], unit="s")
        
        # Estatísticas rápidas
        col_stats1, col_stats2, col_stats3 = st.columns(3)
        with col_stats1:
            st.metric("📦 Total de Pacotes", len(df_logs_show))
        with col_stats2:
            avg_size = df_logs_show["Tamanho (Bytes)"].mean() if len(df_logs_show) > 0 else 0
            st.metric("📏 Tamanho Médio", f"{avg_size:.1f} bytes")
        with col_stats3:
            protocols_count = df_logs_show["Protocolo"].nunique()
            st.metric("🔗 Protocolos Únicos", protocols_count)
        
        # Filtros para a tabela
        col_filter1, col_filter2 = st.columns(2)
        with col_filter1:
            protocol_filter = st.selectbox("Filtrar por Protocolo:", ["Todos"] + list(df_logs_show["Protocolo"].unique()), key=f"protocol_filter_{suffix}")
        with col_filter2:
            show_last = st.number_input("Mostrar últimos N pacotes:", min_value=10, max_value=1000, value=100, key=f"show_last_{suffix}")
        
        # Aplicar filtros
        if protocol_filter != "Todos":
            df_logs_show = df_logs_show[df_logs_show["Protocolo"] == protocol_filter]
        
        df_logs_show = df_logs_show.tail(show_last)
        
        st.dataframe(
            df_logs_show,
            use_container_width=True,
            height=400,
            key=f"dataframe_{suffix}",
            column_config={
                "Protocolo": st.column_config.TextColumn("🔗 Protocolo", width="small"),
                "Src": st.column_config.TextColumn("📤 Origem", width="medium"),
                "Dst": st.column_config.TextColumn("📥 Destino", width="medium"),
                "Sport": st.column_config.NumberColumn("🚪 Porta Orig.", width="small"),
                "Dport": st.column_config.NumberColumn("🚪 Porta Dest.", width="small"),
                "Tamanho (Bytes)": st.column_config.NumberColumn("📏 Tamanho", width="small"),
                "Tempo": st.column_config.DatetimeColumn("🕒 Timestamp", width="medium")
            }
        )

# ----------------------------
# KPIs + Gráfico em tempo real
# ----------------------------
placeholder = st.empty()

# Contador de iterações para chaves únicas
if 'iteration_counter' not in st.session_state:
    st.session_state.iteration_counter = 0

while st.session_state.capture_process is not None and st.session_state.capture_process.is_alive():
    # Incrementar contador a cada iteração
    st.session_state.iteration_counter += 1
    # Atualizar contadores da fila
    while not st.session_state.queue.empty():
        item = st.session_state.queue.get()
        st.session_state.packet_counter = item['counter']
        pkt = item['pkt_obj']

        # Histórico cumulativo apenas dos protocolos selecionados
        hist_entry = {"tempo": time.time(), "TOTAL": st.session_state.packet_counter.get('TOTAL', 0)}
        for proto in ["TCP", "UDP", "ICMP", "OUTROS"]:
            if proto in protocols_to_monitor:
                hist_entry[proto] = st.session_state.packet_counter.get(proto, 0)
        st.session_state.history.append(hist_entry)
        st.session_state.history = st.session_state.history[-100:]

        # Logs detalhados - aplicar filtros também aqui
        def log_match_filters(pkt):
            # Filtros IP e portas
            if src_ip.strip() and getattr(pkt, 'src', None) != src_ip.strip():
                return False
            if dst_ip.strip() and getattr(pkt, 'dst', None) != dst_ip.strip():
                return False
            if src_port.strip() and str(getattr(pkt, 'sport', None)) != src_port.strip():
                return False
            if dst_port.strip() and str(getattr(pkt, 'dport', None)) != dst_port.strip():
                return False
            # Filtros MAC
            eth_src = getattr(pkt, 'src', None)
            eth_dst = getattr(pkt, 'dst', None)
            if src_mac.strip() and eth_src and eth_src.lower() != src_mac.strip().lower():
                return False
            if dst_mac.strip() and eth_dst and eth_dst.lower() != dst_mac.strip().lower():
                return False
            return True

        if log_match_filters(pkt):
            proto = "OUTROS"
            sport = dport = None
            if TCP in pkt:
                proto = "TCP"
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
            elif UDP in pkt:
                proto = "UDP"
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"

            log_entry = {
                "Tempo": time.time(),
                "Protocolo": proto,
                "Src": pkt.src if hasattr(pkt, "src") else "",
                "Dst": pkt.dst if hasattr(pkt, "dst") else "",
                "Sport": sport,
                "Dport": dport,
                "Tamanho (Bytes)": len(pkt)
            }
            st.session_state.packet_logs.append(log_entry)
            st.session_state.packet_logs = st.session_state.packet_logs[-5000:]

    # Atualizar layout dentro do placeholder
    with placeholder.container():
        # Gráficos e métricas baseados apenas nos logs filtrados
        df_logs = pd.DataFrame(st.session_state.packet_logs)
        render_data_display(df_logs, protocols_to_monitor, is_realtime=True, iteration_id=st.session_state.iteration_counter)

    time.sleep(UPDATE_INTERVAL)

# ----------------------------
# Mostrar últimos valores quando parada
# ----------------------------
if st.session_state.capture_process is None or not st.session_state.capture_process.is_alive():
    with placeholder.container():
        df_logs = pd.DataFrame(st.session_state.packet_logs)
        render_data_display(df_logs, protocols_to_monitor, is_realtime=False)

# ----------------------------
# EXPORTAÇÃO DE DADOS
# ----------------------------
st.markdown("---")
st.markdown("### 💾 Exportação de Dados")

if st.session_state.history or st.session_state.packet_logs:
    # DataFrames
    df_history = pd.DataFrame(st.session_state.history)
    df_logs = pd.DataFrame(st.session_state.packet_logs)
    
    if not df_logs.empty and "Tempo" in df_logs.columns:
        # Formatar tempo de forma legível
        df_logs["Tempo"] = pd.to_datetime(df_logs["Tempo"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
        # Garantir que colunas estejam na ordem desejada
        df_logs = df_logs[["Tempo", "Protocolo", "Src", "Dst", "Sport", "Dport", "Tamanho (Bytes)"]]
        # Substituir valores None por string vazia
        df_logs.fillna("", inplace=True)

    # Informações sobre os dados
    col_info1, col_info2 = st.columns(2)
    with col_info1:
        st.info(f"📈 **Histórico:** {len(df_history)} registros temporais")
    with col_info2:
        st.info(f"📋 **Logs:** {len(df_logs)} pacotes capturados")

    # Botões de download organizados
    st.markdown("#### 📊 Histórico Temporal")
    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            label="📄 Exportar Histórico (CSV)",
            data=df_history.to_csv(index=False, sep=';').encode('utf-8'),
            file_name="historico_pacotes.csv",
            mime="text/csv",
            type="secondary",
            use_container_width=True
        )
    with col2:
        st.download_button(
            label="📋 Exportar Histórico (JSON)",
            data=df_history.to_json(orient="records", indent=2).encode('utf-8'),
            file_name="historico_pacotes.json",
            mime="application/json",
            type="secondary",
            use_container_width=True
        )

    st.markdown("#### 📦 Logs Detalhados")
    col3, col4 = st.columns(2)
    with col3:
        st.download_button(
            label="📄 Exportar Logs (CSV)",
            data=df_logs.to_csv(index=False, sep=';').encode('utf-8'),
            file_name="logs_pacotes.csv",
            mime="text/csv",
            type="secondary",
            use_container_width=True
        )
    with col4:
        st.download_button(
            label="📋 Exportar Logs (JSON)",
            data=df_logs.to_json(orient="records", indent=2).encode('utf-8'),
            file_name="logs_pacotes.json",
            mime="application/json",
            type="secondary",
            use_container_width=True
        )
else:
    st.warning("⚠️ Nenhum dado disponível para exportação. Inicie uma captura primeiro!")

st.markdown("---")
st.markdown(
    """
    <div style="text-align: center; padding: 20px; background-color: #f8f9fa; border-radius: 10px; margin-top: 20px;">
        <h4>💡 Dicas de Uso</h4>
        <p>• Gere tráfego abrindo páginas web, pingando ou transmitindo dados</p>
        <p>• Use os filtros avançados para focar em tráfego específico</p>
        <p>• Monitore diferentes protocolos simultaneamente</p>
        <p>• Exporte os dados para análise posterior</p>
        <br>
        <small style="color: #6c757d;">🌐 Monitor de Rede - Desenvolvido com Streamlit & Scapy</small>
    </div>
    """, 
    unsafe_allow_html=True
)
