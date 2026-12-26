"""Puts the built script and styles into one HTML file that opens without a server.
Use: python3 tools/inline.py dist ../index.html"""
import pathlib,re,sys
d=pathlib.Path(sys.argv[1]); h=(d/"index.html").read_text()
css="".join((d/m).read_text() for m in re.findall(r'<link[^>]+href="\./([^"]+\.css)"',h))
js="".join((d/m).read_text() for m in re.findall(r'<script[^>]+src="\./([^"]+\.js)"',h))
h=re.sub(r'\s*<link[^>]+stylesheet[^>]*>','',h); h=re.sub(r'\s*<script[^>]+src=[^>]+></script>','',h)
js=js.replace("</script","<\\/script")
h=h.replace("</head>","<style>"+css+"</style></head>").replace("</body>",'<script type="module">'+js+"</script></body>")
pathlib.Path(sys.argv[2]).write_text(h); print(len(h)//1024,"KB")
