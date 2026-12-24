use super::*;

/// A document/literal service on SOAP 1.1 and 1.2, its types in the WSDL.
const SHOP: &str = r#"<?xml version="1.0"?>
<!DOCTYPE wsdl:definitions [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
<wsdl:definitions name="Shop" targetNamespace="urn:shop" xmlns:tns="urn:shop"
    xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/"
    xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
  <!-- <wsdl:service name="Commented"/> -->
  <wsdl:types>
    <s:schema elementFormDefault="qualified" targetNamespace="urn:shop">
      <s:element name="PlaceOrder"><s:complexType><s:sequence>
        <s:element name="customer" type="s:string"/>
        <s:element name="size" type="tns:Size"/>
        <s:element minOccurs="2" maxOccurs="unbounded" name="line" type="tns:Line"/>
        <s:element minOccurs="0" name="gift" type="s:boolean"/>
        <s:choice><s:element name="card" type="tns:Card"/><s:element name="iban" type="s:string"/></s:choice>
      </s:sequence><s:attribute name="ref" type="s:int" use="required"/><s:attribute name="lang" type="s:language"/></s:complexType></s:element>
      <s:simpleType name="Size"><s:restriction base="s:string"><s:enumeration value="S&amp;M"/><s:enumeration value="L"/></s:restriction></s:simpleType>
      <s:simpleType name="Card"><s:restriction base="s:string"><s:length value="16"/></s:restriction></s:simpleType>
      <s:complexType name="Line"><s:simpleContent><s:extension base="tns:Count"><s:attribute name="sku" type="s:string" use="required"/></s:extension></s:simpleContent></s:complexType>
      <s:simpleType name="Count"><s:restriction base="s:int"><s:minExclusive value="4"/></s:restriction></s:simpleType>
      <s:element name="Auth"><s:complexType><s:sequence><s:element name="token" type="s:string"/></s:sequence></s:complexType></s:element>
    </s:schema>
  </wsdl:types>
  <wsdl:message name="In"><wsdl:part name="parameters" element="tns:PlaceOrder"/></wsdl:message>
  <wsdl:message name="AuthHead"><wsdl:part name="Auth" element="tns:Auth"/></wsdl:message>
  <wsdl:portType name="PT"><wsdl:operation name="PlaceOrder"><wsdl:input message="tns:In"/></wsdl:operation></wsdl:portType>
  <wsdl:binding name="B11" type="tns:PT"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="PlaceOrder"><soap:operation soapAction="urn:shop/PlaceOrder" style="document"/>
      <wsdl:input><soap:body use="literal"/><soap:header message="tns:AuthHead" part="Auth" use="literal"/></wsdl:input></wsdl:operation></wsdl:binding>
  <wsdl:binding name="B12" type="tns:PT"><soap12:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="PlaceOrder"><soap12:operation soapAction="urn:shop/PlaceOrder"/>
      <wsdl:input><soap12:body use="literal"/></wsdl:input></wsdl:operation></wsdl:binding>
  <wsdl:binding name="Get" type="tns:PT"><http:binding verb="GET"/><wsdl:operation name="PlaceOrder"/></wsdl:binding>
  <wsdl:service name="Shop">
    <wsdl:port name="Soap" binding="tns:B11"><soap:address location="http://shop.test:8080/shop.asmx"/></wsdl:port>
    <wsdl:port name="Soap12" binding="tns:B12"><soap12:address location="https://shop.test/shop.asmx?v=2"/></wsdl:port>
    <wsdl:port name="Get" binding="tns:Get"><http:address location="http://shop.test/shop.asmx"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#;

fn parse<'a>(files: &[(&'a str, &'a str)]) -> Vec<(&'a str, Doc<'a>)> {
    files
        .iter()
        .map(|(u, t)| (*u, Doc::parse(t).unwrap()))
        .collect()
}

fn build(files: &[(&str, &str)], id: &str, options: &Options) -> Built {
    let docs = parse(files);
    let s = Service::new(&docs).unwrap();
    let ops = s.operations();
    let op = ops
        .iter()
        .find(|o| o.id == id)
        .unwrap_or_else(|| panic!("no {id}"));
    let built = s.build(op, options).unwrap();
    // Always XML, with the length its head says.
    let (head, xml) = built.raw.split_once("\r\n\r\n").unwrap();
    Doc::parse(xml).unwrap();
    assert!(head.ends_with(&format!("Content-Length: {}", xml.len())));
    built
}

/// A WSDL with one operation `Op` in `style`, whose message has `parts`.
fn wsdl(style: &str, usage: &str, parts: &str, schema: &str) -> String {
    format!(
        r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:t" xmlns:t="urn:t"
        xmlns:x="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
        xmlns:enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
        <types>{schema}</types><message name="M">{parts}</message>
        <portType name="P"><operation name="Op"><input message="t:M"/></operation></portType>
        <binding name="B" type="t:P"><soap:binding style="{style}"/><operation name="Op"><soap:operation soapAction=""/>
        <input><soap:body use="{usage}" namespace="urn:rpc"/></input></operation></binding>
        <service name="S"><port name="P" binding="t:B"><soap:address location="http://t.test/"/></port></service></definitions>"#
    )
}

fn schema(body: &str) -> String {
    format!(r#"<x:schema targetNamespace="urn:t" elementFormDefault="qualified">{body}</x:schema>"#)
}

const PART: &str = r#"<part name="p" element="t:Op"/>"#;

#[test]
fn operations_of_the_soap_ports_only() {
    let docs = parse(&[("http://shop.test/?wsdl", SHOP)]);
    let s = Service::new(&docs).unwrap();
    assert_eq!(s.title(), "Shop");
    let ops: Vec<_> = s
        .operations()
        .into_iter()
        .map(|o| (o.id, o.soap, o.address))
        .collect();
    assert_eq!(
        ops,
        [
            (
                "Shop.Soap.PlaceOrder".to_string(),
                "1.1",
                "http://shop.test:8080/shop.asmx"
            ),
            (
                "Shop.Soap12.PlaceOrder".to_string(),
                "1.2",
                "https://shop.test/shop.asmx?v=2"
            ),
        ]
    );
}

#[test]
fn a_soap_11_document_request() {
    let b = build(&[("", SHOP)], "Shop.Soap.PlaceOrder", &Options::default());
    assert_eq!(b.url, "http://shop.test:8080/shop.asmx");
    let (head, xml) = b.raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with(
        "POST /shop.asmx HTTP/1.1\r\nHost: shop.test:8080\r\nContent-Type: text/xml; charset=utf-8\r\n\
         SOAPAction: \"urn:shop/PlaceOrder\"\r\nContent-Length: "
    ));
    assert_eq!(
        xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ns1="urn:shop">
  <soapenv:Header>
    <ns1:Auth>
      <ns1:token>example</ns1:token>
    </ns1:Auth>
  </soapenv:Header>
  <soapenv:Body>
    <ns1:PlaceOrder ref="1">
      <ns1:customer>example</ns1:customer>
      <ns1:size>S&amp;M</ns1:size>
      <ns1:line sku="example">5</ns1:line>
      <ns1:line sku="example">5</ns1:line>
      <ns1:card>exampleaaaaaaaaa</ns1:card>
    </ns1:PlaceOrder>
  </soapenv:Body>
</soapenv:Envelope>
"#
    );
    assert_eq!(
        b.notes,
        ["a choice: card is written; it could also be iban"]
    );
}

#[test]
fn a_soap_12_request_with_every_option() {
    let options = Options {
        endpoint: "https://staging.test/svc",
        headers: "Cookie: sid=1\n\nX-A: b\n",
        optional: true,
        marked: true,
    };
    let b = build(&[("", SHOP)], "Shop.Soap12.PlaceOrder", &options);
    assert_eq!(b.url, "https://staging.test/svc");
    assert!(b.raw.starts_with(
        "POST /svc HTTP/1.1\r\nHost: staging.test\r\n\
         Content-Type: application/soap+xml; charset=utf-8; action=\"urn:shop/PlaceOrder\"\r\n\
         Cookie: sid=1\r\nX-A: b\r\nContent-Length: "
    ));
    assert!(b.raw.contains("http://www.w3.org/2003/05/soap-envelope"));
    assert!(b.raw.contains(r#"ref="§1§" lang="§en§""#));
    assert!(b.raw.contains("<ns1:gift>§true§</ns1:gift>"));
}

#[test]
fn rpc_literal_and_encoded() {
    let types = schema(
        r#"<x:complexType name="Item"><x:sequence><x:element name="n" type="x:int" form="unqualified"/></x:sequence></x:complexType>
        <x:complexType name="Items"><x:complexContent><x:restriction base="enc:Array"><x:attribute ref="enc:arrayType" wsdl:arrayType="t:Item[]"/></x:restriction></x:complexContent></x:complexType>"#,
    );
    let parts = r#"<part name="a" type="x:string"/><part name="items" type="t:Items"/>"#;
    let literal = wsdl("rpc", "literal", parts, &types);
    let b = build(&[("", &literal)], "S.P.Op", &Options::default());
    assert!(b.raw.contains(
        "    <ns1:Op>\n      <a>example</a>\n      <items soapenc:arrayType=\"ns2:Item[1]\">\n"
    ));
    let encoded = wsdl("rpc", "encoded", parts, &types);
    let b = build(&[("", &encoded)], "S.P.Op", &Options::default());
    for part in [
        "<ns1:Op soapenv:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
        "<a xsi:type=\"xsd:string\">example</a>",
        "<item xsi:type=\"ns2:Item\">\n          <n xsi:type=\"xsd:int\">1</n>",
        "xmlns:ns1=\"urn:rpc\"",
        "xmlns:ns2=\"urn:t\"",
    ] {
        assert!(b.raw.contains(part), "{part} not in {}", b.raw);
    }
}

#[test]
fn types_that_extend_stand_in_and_repeat() {
    let text = wsdl(
        "document",
        "literal",
        PART,
        &schema(
            r#"<x:element name="Op"><x:complexType><x:sequence>
              <x:element name="pay" type="t:Payment"/><x:element ref="t:animal"/><x:element name="tree" type="t:Tree"/><x:element name="gone" type="t:Missing"/>
            </x:sequence></x:complexType></x:element>
            <x:complexType name="Payment" abstract="true"><x:sequence><x:element name="amount" type="x:decimal"/></x:sequence></x:complexType>
            <x:complexType name="Cash"><x:complexContent><x:extension base="t:Payment"><x:sequence><x:element name="till"><x:simpleType><x:restriction base="x:decimal"><x:totalDigits value="6"/><x:fractionDigits value="0"/></x:restriction></x:simpleType></x:element></x:sequence></x:extension></x:complexContent></x:complexType>
            <x:element name="animal" abstract="true" type="x:string"/><x:element name="dog" substitutionGroup="t:animal"/>
            <x:complexType name="Tree"><x:sequence><x:element name="v" type="x:int" default="7"/><x:element name="kid" type="t:Tree" minOccurs="0"/><x:element name="twin" type="t:Tree"/></x:sequence></x:complexType>"#,
        ),
    );
    let options = Options {
        optional: true,
        ..Options::default()
    };
    let b = build(&[("", &text)], "S.P.Op", &options);
    let flat: String = b.raw.lines().map(str::trim).collect();
    assert!(flat.contains(
        "<ns1:pay xsi:type=\"ns1:Cash\"><ns1:amount>1.5</ns1:amount><ns1:till>1</ns1:till></ns1:pay>\
         <ns1:dog>example</ns1:dog><ns1:tree><ns1:v>7</ns1:v><ns1:twin/></ns1:tree><ns1:gone/>"
    ), "{flat}");
    assert_eq!(b.notes.len(), 4, "{:?}", b.notes);
}

#[test]
fn documents_that_import_each_other() {
    let main = wsdl(
        "document",
        "literal",
        PART,
        r#"<x:schema><x:import namespace="urn:t" schemaLocation="xsd/a.xsd"/></x:schema>"#,
    );
    // b.xsd has no namespace of its own: it takes that of a.xsd, and so do
    // the names in it.
    let a = r#"<x:schema xmlns:x="http://www.w3.org/2001/XMLSchema" xmlns="urn:t" targetNamespace="urn:t" elementFormDefault="qualified"><x:include schemaLocation="../b.xsd"/><x:element name="Op" type="Both"/></x:schema>"#;
    let b = r#"<x:schema xmlns:x="http://www.w3.org/2001/XMLSchema" elementFormDefault="qualified"><x:complexType name="Both"><x:sequence><x:element name="one" type="Code"/></x:sequence></x:complexType><x:simpleType name="Code"><x:restriction base="x:string"><x:maxLength value="2"/></x:restriction></x:simpleType></x:schema>"#;
    let (u, ua, ub) = (
        "http://t.test/ws/s?wsdl",
        "http://t.test/ws/xsd/a.xsd",
        "http://t.test/ws/b.xsd",
    );
    assert_eq!(imports(u, &Doc::parse(&main).unwrap()), [ua]);
    assert_eq!(imports(ua, &Doc::parse(a).unwrap()), [ub]);
    let built = build(
        &[(u, &main), (ua, a), (ub, b)],
        "S.P.Op",
        &Options::default(),
    );
    assert!(
        built.raw.contains("<ns1:Op>\n      <ns1:one>ex</ns1:one>"),
        "{}",
        built.raw
    );
    // Without them the request says what is missing.
    let built = build(&[(u, &main)], "S.P.Op", &Options::default());
    assert!(built.notes[0].contains("not defined in the documents read"));
}

#[test]
fn a_type_that_doubles_at_every_level_stays_bounded() {
    let mut types = String::from(r#"<x:element name="Op" type="t:T0"/>"#);
    for i in 0..60 {
        types.push_str(&format!(
            r#"<x:complexType name="T{i}"><x:sequence><x:element name="a" type="t:T{n}"/><x:element name="b" type="t:T{n}"/></x:sequence></x:complexType>"#,
            n = i + 1
        ));
    }
    let text = wsdl("document", "literal", PART, &schema(&types));
    let b = build(&[("", &text)], "S.P.Op", &Options::default());
    assert!(b.raw.len() < 1 << 20);
    assert!(b.notes.iter().any(|n| n.contains("too large")));
}

#[test]
fn what_is_not_a_wsdl_is_refused() {
    let err = |text| match Doc::parse(text) {
        Ok(d) => {
            let docs = [("", d)];
            Service::new(&docs).err().unwrap()
        }
        Err(e) => e,
    };
    assert!(err("").contains("not XML"));
    assert!(err("<html></html>").contains("<html>"));
    assert!(err("<a><b></a>").contains("byte 6"));
    assert!(err("<a").contains("cut off"));
    assert!(err("<!-- <a/>").contains("not closed"));
    assert!(err("<description xmlns=\"http://www.w3.org/ns/wsdl\"/>").contains("2.0"));
    assert!(err(&"<a>".repeat(5000)).contains("nested too deeply"));
}

#[test]
fn an_address_or_header_that_would_break_the_request_is_refused() {
    let docs = parse(&[("", SHOP)]);
    let s = Service::new(&docs).unwrap();
    let op = &s.operations()[0];
    let with = |endpoint, headers| {
        s.build(
            op,
            &Options {
                endpoint,
                headers,
                ..Options::default()
            },
        )
    };
    assert!(with("net.tcp://shop.test/", "").is_err());
    assert!(with("http://shop.test/a b", "").is_err());
    assert!(with("", "no colon").is_err());
    assert!(with("", "A: b").is_ok());
}

#[test]
fn urls() {
    for (base, to, want) in [
        ("http://a.test/x/s?wsdl", "t.xsd", "http://a.test/x/t.xsd"),
        (
            "http://a.test/x/s?wsdl",
            "?xsd=1",
            "http://a.test/x/s?xsd=1",
        ),
        (
            "http://a.test/x/s?wsdl",
            "../../t.xsd?a=/..",
            "http://a.test/t.xsd?a=/..",
        ),
        ("http://a.test/x/s", "/r", "http://a.test/r"),
        ("http://a.test", "r", "http://a.test/r"),
        ("https://a.test/x", "//b.test/r", "https://b.test/r"),
        ("https://a.test/x", "http://b.test/r", "http://b.test/r"),
        ("", "r.xsd", "r.xsd"),
    ] {
        assert_eq!(url::join(base, to), want);
    }
    assert_eq!(
        url::origin("HTTP://A.test:80/x"),
        url::origin("http://a.test")
    );
    assert_ne!(url::origin("https://a.test"), url::origin("http://a.test"));
    assert_eq!(
        url::split("http://u:p@a.test?q"),
        Some(("http", "a.test", "/?q".to_string()))
    );
}

#[test]
fn an_edited_request_is_put_right() {
    assert_eq!(
        on_the_wire("POST / HTTP/1.1\nHost: a\ncontent-length: 9\nX: 1\n\n<é>\n").unwrap(),
        "POST / HTTP/1.1\r\nHost: a\r\nX: 1\r\nContent-Length: 5\r\n\r\n<é>\n"
    );
    assert!(on_the_wire("POST / HTTP/1.1\r\nHost: a\r\n").is_err());
}
