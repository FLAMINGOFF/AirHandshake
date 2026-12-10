# Protocol and evidence

Use the workbench to distinguish 802.11 discovery and association, the EAPOL four-way handshake, and later protected traffic. Beacon and probe-response fields describe AP capabilities. Association and EAPOL observations provide the session-specific context used to assess the negotiated profile.

| Role | Direction | Evidence in a conventional pairwise exchange |
| --- | --- | --- |
| M1 | AP → STA | ACK flag and AP nonce presence |
| M2 | STA → AP | MIC flag, station nonce presence, and response counter |
| M3 | AP → STA | Install, ACK, and MIC flags, AP nonce presence, and a later counter |
| M4 | STA → AP | MIC and Secure flags with an M3 response counter |

Inspect the evidence panel for actual fields and classification reasons. Pairwise role recognition uses direction and Key Information flags. The TShark message hint can corroborate the classification or expose a disagreement. Group key messages use a separate role. [Wireshark EAPOL field reference](https://www.wireshark.org/docs/dfref/e/eapol.html) · [Wireshark RSNA EAPOL field reference](https://www.wireshark.org/docs/dfref/w/wlan_rsna_eapol.html)

Attempt attribution starts with the capture stream, BSSID and station. Response counters, nonce relationships, association boundaries, and the time window help constrain possible associations. Each supporting observation still points to its original frame. A gap represents an unobserved stage, and ambiguous attribution can leave several plausible attempts. Replay counters retain their decimal string representation so large values survive JSON round-trips.

FCS failures, truncated frames, and malformed dissections remain visible as low-trust evidence. Only trusted observations can change session boundaries, the SSID, or the negotiated profile. AirHandshake can fill a missing SSID from a trustworthy management frame on the same stream and BSSID. The attempt data records whether the source follows the exchange and flags conflicting values as ambiguous.

Radiotap and PPI can report a bad checksum through encapsulation metadata. For standard Prism headers the parser uses available WLAN checksum status from TShark. AirHandshake keeps original frame numbers across all four supported wireless link types.

Seeing M1–M4 means the capture contains frames attributable to those roles. Repeated handshake frames can reflect retransmission, duplicate capture or state-machine retries. A later protected data frame or disconnect frame is another observation and cannot establish the AP’s state, DHCP success or internet connectivity on its own.

The fixed synthetic MIC lesson illustrates that M2 supplies evidence about a station-generated message, while M3 supplies separate evidence about an AP-generated message. PMK, PTK and MIC are explained by their roles in key confirmation. The application provides no candidate verifier for imported captures. [Design and references](DESIGN.zh-CN.md#21-参考资料与事实范围)
