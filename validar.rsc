/system script
add dont-require-permissions=no name=validar owner=admin policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon source=":\
    log warning \"LEYENDO LOGIN WEB\"\r\
    \n\r\
    \n:local t [/system clock get time]\r\
    \n\r\
    \n:local url (\"https://mistyrose-tapir-587129.hostingersite.com/netvulls_\
    panel/login_ELPUENTE.txt\?v=\" . \$t)\r\
    \n\r\
    \n/tool fetch url=\$url dst-path=login.txt mode=https http-header-field=\"\
    Cache-Control: no-cache\"\r\
    \n\r\
    \n:delay 2\r\
    \n\r\
    \n:local cmd [/file get login.txt contents]\r\
    \n\r\
    \n:if ([:len \$cmd] < 5) do={\r\
    \n    :return\r\
    \n}\r\
    \n\r\
    \n:log warning (\"LOGIN RAW: \" . \$cmd)\r\
    \n\r\
    \n# SOLO PROCESA SI ES LOGIN\r\
    \n:if ([:find \$cmd \"LOGIN|\"] = nil) do={\r\
    \n    :return\r\
    \n}\r\
    \n\r\
    \n# EXTRAER USER\r\
    \n:local uStart ([:find \$cmd \"user=\"] + 5)\r\
    \n:local uEnd [:find \$cmd \"|\" \$uStart]\r\
    \n:local usuario [:pick \$cmd \$uStart \$uEnd]\r\
    \n\r\
    \n# EXTRAER PIN\r\
    \n:local pStart ([:find \$cmd \"pin=\"] + 4)\r\
    \n:local pEnd [:find \$cmd \"|\" \$pStart]\r\
    \n:local pin [:pick \$cmd \$pStart \$pEnd]\r\
    \n\r\
    \n:log warning (\"USER: \" . \$usuario)\r\
    \n\r\
    \n# VALIDAR PPP\r\
    \n:local idUser [/ppp secret find name=\$usuario]\r\
    \n\r\
    \n:if ([:len \$idUser] = 0) do={\r\
    \n    :log warning (\"NO EXISTE -> \" . \$usuario)\r\
    \n    :return\r\
    \n}\r\
    \n\r\
    \n:local passReal [/ppp secret get \$idUser password]\r\
    \n\r\
    \n:if (\$passReal != \$pin) do={\r\
    \n    :log warning (\"PIN INCORRECTO -> \" . \$usuario)\r\
    \n    :return\r\
    \n}\r\
    \n\r\
    \n# VERIFICAR CORTADO\r\
    \n:local bloqueado [/ip firewall address-list find where comment~\$usuario\
    ]\r\
    \n\r\
    \n:if ([:len \$bloqueado] > 0) do={\r\
    \n    :log warning (\"CLIENTE CORTADO -> \" . \$usuario)\r\
    \n    :return\r\
    \n}\r\
    \n\r\
    \n# LOGIN OK\r\
    \n:log warning (\"LOGIN OK -> \" . \$usuario)\r\
    \n\r\
    \n/tool fetch url=(\"https://api.telegram.org/bot\".\$token.\"/sendMessage\
    \?chat_id=\".\$chatid.\"&text=LOGIN OK -> \".\$usuario) keep-result=no\r\
    \n\r\
    \n# LIMPIAR ARCHIVO\r\
    \n/tool fetch url=(\"https://mistyrose-tapir-587129.hostingersite.com/netv\
    ulls_panel/clear_login.php\?zona=ELPUENTE\") keep-result=no"
