use std::cell::RefCell;

use ic_http_certification::{
    utils::add_v2_certificate_header, DefaultCelBuilder, DefaultResponseCertification,
    HttpCertification, HttpCertificationPath, HttpCertificationTree, HttpCertificationTreeEntry,
    HttpResponse, StatusCode, CERTIFICATE_EXPRESSION_HEADER_NAME,
};

use crate::origins;

struct Asset {
    tree: HttpCertificationTree,
    path: HttpCertificationPath<'static>,
    certification: HttpCertification,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

thread_local! {
    static ASSET: RefCell<Option<Asset>> = const { RefCell::new(None) };
}

pub fn certify(origins: &[String]) {
    let body = origins::body(origins);
    let cel = DefaultCelBuilder::response_only_certification()
        .with_response_certification(DefaultResponseCertification::certified_response_headers(
            vec![
                "Content-Type",
                "Access-Control-Allow-Origin",
                CERTIFICATE_EXPRESSION_HEADER_NAME,
            ],
        ))
        .build();
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
        (
            CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
            cel.to_string(),
        ),
    ];
    let response = HttpResponse::ok(body.clone(), headers.clone()).build();
    let certification = HttpCertification::response_only(&cel, &response, None)
        .unwrap_or_else(|_| ic_cdk::trap("certification"));
    let path = HttpCertificationPath::exact(origins::PATH);
    let entry = HttpCertificationTreeEntry::new(path.clone(), certification);
    let mut tree = HttpCertificationTree::default();
    tree.insert(&entry);
    ic_cdk::api::certified_data_set(tree.root_hash());
    ASSET.with(|asset| {
        *asset.borrow_mut() = Some(Asset {
            tree,
            path,
            certification,
            body,
            headers,
        });
    });
}

pub fn respond(method: &str, url: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let path = url.split('?').next().unwrap_or("");
    if method != "GET" || path != origins::PATH {
        return not_found();
    }
    let Some(certificate) = ic_cdk::api::data_certificate() else {
        return not_found();
    };
    ASSET.with(|asset| {
        let asset = asset.borrow();
        let Some(asset) = asset.as_ref() else {
            return not_found();
        };
        let entry = HttpCertificationTreeEntry::new(asset.path.clone(), asset.certification);
        let Ok(witness) = asset.tree.witness(&entry, origins::PATH) else {
            return not_found();
        };
        let mut response = HttpResponse::ok(asset.body.clone(), asset.headers.clone()).build();
        add_v2_certificate_header(
            &certificate,
            &mut response,
            &witness,
            &asset.path.to_expr_path(),
        );
        (
            response.status_code().as_u16(),
            response.headers().to_vec(),
            response.body().to_vec(),
        )
    })
}

fn not_found() -> (u16, Vec<(String, String)>, Vec<u8>) {
    let response = HttpResponse::builder()
        .with_status_code(StatusCode::NOT_FOUND)
        .with_headers(vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
        ])
        .with_body(b"not found".as_slice())
        .build();
    (
        response.status_code().as_u16(),
        response.headers().to_vec(),
        response.body().to_vec(),
    )
}
