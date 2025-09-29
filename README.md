# 🌐 Network Monitor

Monitor de tráfego de rede em tempo real com interface web moderna. Captura e analisa pacotes de rede em tempo real, oferecendo visualizações interativas, métricas detalhadas e filtros avançados para monitoramento e análise de tráfego de rede.

## ✨ Funcionalidades

- 📊 **Dashboard em tempo real** com métricas visuais
- 🎯 **Monitoramento por protocolo** (TCP, UDP, ICMP, OUTROS)  
- 🔍 **Filtros avançados** por IP, porta e endereço MAC
- 📈 **Gráficos interativos** com Plotly (barras e evolução temporal)
- 📋 **Logs detalhados** de pacotes capturados
- 💾 **Exportação de dados** em CSV e JSON
- 🎨 **Interface moderna** com sidebar responsiva
- ⚡ **Atualização a cada 0,5 segundos**

## 🚀 Instalação

### 1. Clone o repositório
```bash
git clone https://github.com/Duarte-Lourenco/Network-Monitor.git
cd Network-Monitor
```

### 2. Crie e ative um ambiente virtual (recomendado)
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Instale as dependências
```bash
pip install -r requirements.txt
```

### 4. Instale Npcap (Windows)
Se estiver no Windows, baixe e instale o [Npcap](https://npcap.com/) para captura de pacotes.

## 📦 Dependências

O projeto requer as seguintes bibliotecas Python:

- **Python 3.8+** (testado com Python 3.13)
- **streamlit** - Framework para interface web
- **scapy** - Biblioteca para captura e análise de pacotes
- **pandas** - Manipulação e análise de dados
- **plotly** - Gráficos interativos
- **multiprocessing** (biblioteca padrão) - Processamento paralelo

### requirements.txt
```txt
streamlit>=1.28.0
scapy>=2.5.0
pandas>=2.0.0
plotly>=5.0.0
```

## 🔧 Identificar sua Placa de Rede

Antes de executar o aplicativo, é importante saber qual interface de rede usar:

### Windows
```powershell
# Comando básico
ipconfig

# Informações detalhadas
ipconfig /all

# Ver interfaces de rede
netsh interface show interface
```

### Linux
```bash
# Listar interfaces
ip link show
# ou
ifconfig -a

# Ver configuração de IP
ip addr show
```

### macOS
```bash
# Listar interfaces
ifconfig -a

# Ver rotas de rede
netstat -rn
```

### 💡 Dicas para Identificar a Interface Correta

1. **Ethernet (cabo)**: Geralmente chamada de:
   - Windows: "Ethernet", "Local Area Connection"
   - Linux: "eth0", "enp0s3", "ens33"
   - macOS: "en0", "en1"

2. **Wi-Fi (sem fios)**: Geralmente chamada de:
   - Windows: "Wi-Fi", "Wireless Network Connection"  
   - Linux: "wlan0", "wlp3s0"
   - macOS: "en0", "en1"

3. **Procure pelo IP que está a usar**: 
   - Se está ligado via cabo, use a interface Ethernet
   - Se está ligado via Wi-Fi, use a interface wireless
   - Verifique qual tem o IP da sua rede local (ex: 192.168.x.x)

## ▶️ Execução

### Execute com privilégios de administrador:

**Windows:**
```powershell
# Abra PowerShell como Administrador e execute:
streamlit run app.py
```

**Linux/macOS:**
```bash
sudo streamlit run app.py
```

### Acesse a aplicação
Abra o navegador em: **http://localhost:8501**

## 🎯 Como Usar

1. **Selecione a Interface**: Na sidebar, escolha sua placa de rede
2. **Escolha os Protocolos**: Marque quais protocolos monitorar (TCP, UDP, ICMP, OUTROS)
3. **Configure Filtros** (opcional): Defina filtros por IP, porta ou MAC
4. **Inicie a Captura**: Clique em "🚀 Iniciar Captura"
5. **Gere Tráfego**: Abra páginas web, faça downloads, pings, etc.
6. **Analise os Dados**: Veja gráficos e logs em tempo real
7. **Exporte Dados**: Use os botões de exportação para salvar os resultados

## 🔍 Filtros Avançados

- **IP de Origem/Destino**: Filtre por endereços IP específicos
- **Porta de Origem/Destino**: Monitore portas específicas (80, 443, 22, etc.)
- **MAC de Origem/Destino**: Filtre por endereços MAC específicos

## 📊 Visualizações

- **Cards de Métricas**: Totais por protocolo com ícones coloridos
- **Gráfico de Barras**: Distribuição de pacotes por protocolo
- **Gráfico de Linha**: Evolução temporal cumulativa
- **Tabela de Logs**: Detalhes de cada pacote capturado

## � Exportação

Exporte seus dados em dois formatos:
- **CSV**: Para análise em Excel/planilhas
- **JSON**: Para processamento programático

## ⚠️ Requisitos do Sistema

- **Privilégios de Administrador/Root**: Necessário para captura de pacotes
- **Npcap/Libpcap**: Drivers de captura de pacotes instalados
- **Conexão de Rede Ativa**: Para gerar tráfego de teste

## 🐛 Resolução de Problemas

### Erro "Permission Denied"
- Execute como administrador (Windows) ou com sudo (Linux/macOS)

### Erro "No module named 'scapy'"
- Instale as dependências: `pip install -r requirements.txt`

### Interface não lista placas de rede
- Verifique se Npcap está instalado (Windows)
- Execute com privilégios adequados

### Não captura pacotes
- Verifique se selecionou a interface correta
- Gere tráfego (navegue na web, faça ping)
- Verifique firewall e antivírus

## 🤝 Contribuição

Contribuições são bem-vindas! Sinta-se à vontade para:
- Reportar bugs
- Sugerir melhorias
- Submeter pull requests

## 📄 Licença

Este projeto é open source e está disponível sob a licença MIT.