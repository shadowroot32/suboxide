//! Registry of all passive sources, ported from `pkg/passive/sources.go`.

use crate::subscraping::Source;

pub mod alienvault;
pub mod anubis;
pub mod bevigil;
pub mod bufferover;
pub mod builtwith;
pub mod c99;
pub mod censys;
pub mod certspotter;
pub mod chaos;
pub mod chinaz;
pub mod commoncrawl;
pub mod crtname;
pub mod crtsh;
pub mod digitalyama;
pub mod dnsdb;
pub mod dnsdumpster;
pub mod dnsrepo;
pub mod domainsproject;
pub mod driftnet;
pub mod fofa;
pub mod fullhunt;
pub mod github;
pub mod hackertarget;
pub mod hudsonrock;
pub mod intelx;
pub mod leakix;
pub mod merklemap;
pub mod netlas;
pub mod onyphe;
pub mod profundis;
pub mod pugrecon;
pub mod quake;
pub mod rapiddns;
pub mod reconeer;
pub mod redhuntlabs;
pub mod robtex;
pub mod scanmalware;
pub mod securitytrails;
pub mod shodan;
pub mod sitedossier;
pub mod subdomaincenter;
pub mod thc;
pub mod threatbook;
pub mod urlscan;
pub mod validin;
pub mod virustotal;
pub mod waybackarchive;
pub mod whoisxmlapi;
pub mod windvane;
pub mod zoomeyeapi;

/// Every built-in source, in the same order as the Go `AllSources`.
pub fn all_sources() -> Vec<Box<dyn Source>> {
    vec![
        alienvault::new(),
        anubis::new(),
        bevigil::new(),
        bufferover::new(),
        builtwith::new(),
        c99::new(),
        censys::new(),
        certspotter::new(),
        chaos::new(),
        chinaz::new(),
        commoncrawl::new(),
        crtname::new(),
        crtsh::new(),
        digitalyama::new(),
        dnsdb::new(),
        dnsdumpster::new(),
        dnsrepo::new(),
        domainsproject::new(),
        driftnet::new(),
        fofa::new(),
        fullhunt::new(),
        github::new(),
        hackertarget::new(),
        hudsonrock::new(),
        intelx::new(),
        leakix::new(),
        merklemap::new(),
        netlas::new(),
        onyphe::new(),
        profundis::new(),
        pugrecon::new(),
        quake::new(),
        rapiddns::new(),
        reconeer::new(),
        redhuntlabs::new(),
        robtex::new(),
        scanmalware::new(),
        securitytrails::new(),
        shodan::new(),
        sitedossier::new(),
        subdomaincenter::new(),
        thc::new(),
        threatbook::new(),
        urlscan::new(),
        validin::new(),
        virustotal::new(),
        waybackarchive::new(),
        whoisxmlapi::new(),
        windvane::new(),
        zoomeyeapi::new(),
    ]
}
