#![cfg(target_os = "linux")]
use futures::StreamExt;
use plexus::PeerInterface;
use plexus_desktop::{Policy, desktop::Desktop};
use tokio::{
    sync::watch,
    time::{Duration, timeout},
};

fn client(policy: &Policy, id: &str, closed: watch::Receiver<()>) -> plexus::Connection {
    let (a, b) = plexus::pair();
    let mut server = plexus::Server::new();
    let ctx = policy.session(id.to_owned(), closed, || Some(false));
    plexus_desktop::mount(&mut server, Some(ctx));
    tokio::spawn(std::sync::Arc::new(server).serve_as(b, plexus::Caller::new(id)));
    let (conn, driver) = plexus::Connection::new(a, None);
    tokio::spawn(driver);
    conn
}

#[tokio::test]
async fn no_implicit_grants() {
    let p = Policy::default();
    let (_tx, rx) = watch::channel(());
    let ada = Desktop::client(client(&p, "ada", rx));
    p.access("ada".into(), "view".into(), || Some(false))
        .unwrap();
    assert!(ada.snapshot().await.is_err());
    assert!(ada.recall(0).await.is_err());
    assert!(
        p.access("ada".into(), "control".into(), || Some(false))
            .is_err()
    );
    assert!(p.access("eve".into(), "observe".into(), || None).is_err());
}

#[tokio::test]
#[ignore = "run in the private display from check-observations"]
async fn isolated_observers() {
    assert_eq!(std::env::var("PLEXUS_PRIVATE_SCREEN").unwrap(), "1");
    use x11rb::{connection::Connection, protocol::xproto::*};
    let (conn, index) = x11rb::connect(None).unwrap();
    let root = conn.setup().roots[index].root;
    let paint = |color| {
        conn.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().background_pixel(color),
        )
        .unwrap()
        .check()
        .unwrap();
        conn.clear_area(false, root, 0, 0, 0, 0)
            .unwrap()
            .check()
            .unwrap();
    };
    paint(0x112233);
    let p = Policy::default();
    let grant = |id: &str, right: &str| p.access(id.into(), right.into(), || Some(false)).unwrap();
    let (_a, ra) = watch::channel(());
    let (b, rb) = watch::channel(());
    let ada = Desktop::client(client(&p, "ada", ra));
    let bea = Desktop::client(client(&p, "bea", rb));
    grant("ada", "observe");
    grant("bea", "changes");
    assert!(bea.snapshot().await.is_err());
    let mut frames = ada.observe().unwrap();
    let mut changes = bea.changes().unwrap();
    let wait = Duration::from_secs(5);
    let f = timeout(wait, frames.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let c = timeout(wait, changes.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(f.revision, c.revision);
    assert_eq!(
        timeout(wait, bea.wait_for_change(0))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .revision,
        c.revision
    );
    // A successful poll with no newer revision is an ordinary absence.
    assert!(
        timeout(Duration::from_secs(36), bea.wait_for_change(u64::MAX))
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(f.jpeg_base64.starts_with("/9j/"));
    assert_eq!((f.source_width, f.source_height), (800, 600));
    assert!(ada.recall(0).await.is_err());
    grant("ada", "recall");
    assert!(ada.recall(0).await.unwrap().is_none());
    assert!(
        timeout(Duration::from_millis(650), frames.next())
            .await
            .is_err()
    );
    paint(0x883344);
    let f2 = timeout(wait, frames.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(f2.revision > f.revision);
    assert_ne!(f.jpeg_base64, f2.jpeg_base64);
    assert_eq!(ada.recall(0).await.unwrap().unwrap().revision, f2.revision);
    assert_eq!(
        timeout(wait, changes.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .revision,
        f2.revision
    );
    grant("ada", "no-recall");
    assert!(ada.recall(0).await.is_err());
    grant("ada", "no-observe");
    grant("ada", "observe");
    assert_eq!(
        timeout(wait, frames.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .code(),
        Some("denied")
    );
    assert!(frames.next().await.is_none());
    paint(0x556600);
    assert!(
        timeout(wait, changes.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .revision
            > f2.revision
    );
    drop(b);
    assert_eq!(
        timeout(wait, changes.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .code(),
        Some("denied")
    );
    assert!(changes.next().await.is_none());
    assert!(ada.snapshot().await.is_ok());
    p.revoke("ada", false);
    assert!(ada.snapshot().await.is_err());
}
