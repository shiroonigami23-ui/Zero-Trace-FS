"""Streamlit front end for Zero-Trace FS.  Run with:  streamlit run app.py"""

import os

import streamlit as st

from ztfs import VaultAuthError, Volume, init_vault
from ztfs.analysis import vault_report
from ztfs.kdf import PROFILES

st.set_page_config(page_title="Zero-Trace FS", page_icon="👻")
st.title("👻 Zero-Trace FS")
st.caption("A deniable vault: every byte of the file looks like random noise.")

path = st.sidebar.text_input("Vault file", "vault.bin")
level = st.sidebar.selectbox("Level", [0, 1], format_func=lambda i: "outer (0)" if i == 0 else "hidden (1)")
kdf = st.sidebar.selectbox("KDF profile", list(PROFILES))
password = st.sidebar.text_input("Password", type="password")

if not os.path.exists(path):
    size = st.number_input("Size (MiB)", 4, 2048, 32)
    if st.button("Create vault of random bytes"):
        init_vault(path, size)
        st.rerun()
    st.stop()

tab_files, tab_audit = st.tabs(["Files", "Noise audit"])

with tab_files:
    if not password:
        st.info("Enter a password in the sidebar.")
    else:
        try:
            vol = Volume.open(path, password, region=level, kdf=kdf)
        except VaultAuthError:
            vol = None
            st.error("Wrong password, or no volume exists at this level.")
            if st.button("Create a new volume with this password"):
                Volume.create(path, password, region=level, kdf=kdf).close()
                st.rerun()
        if vol:
            with vol:
                up = st.file_uploader("Add a file")
                if up and st.button("Store"):
                    vol.put("/" + up.name, up.getvalue())
                    st.rerun()
                for entry in vol.ls("/"):
                    if entry["type"] != "file":
                        continue
                    a, b, c = st.columns([4, 1, 1])
                    a.write(f"{entry['name']} · {entry['size']:,} bytes")
                    b.download_button("Get", vol.get("/" + entry["name"]), file_name=entry["name"],
                                      key="dl" + entry["name"])
                    if c.button("Delete", key="rm" + entry["name"]):
                        vol.rm("/" + entry["name"])
                        st.rerun()
                u = vol.usage()
                st.caption(f"{u['data_blocks_used']} of {u['region_blocks']} blocks used")

with tab_audit:
    if st.button("Analyse vault bytes"):
        st.json(vault_report(path))
