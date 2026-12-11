import socket, struct, time

def get_ntp_time_func (ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0) -> (float):
    """
    This function is meant to get the current Unix timestamp using an NTP server.

    :param ntp_server: The hostname or IPv4 address of the NTP server.
    :type ntp_server: str

    :param timeout: The socket timeout in seconds.
    :type timeout: float

    :return: The Unix timestamp estimated at the time the reply arrived.
    :rtype: float
    """

    # Define the NTP epoch offset and timestamp units.
    ntp_epoch_delta = 2_208_988_800
    fraction_scale = 1 << 32
    timestamp_range = 1 << 64
    half_range = timestamp_range // 2

    # Calculate the signed difference across NTP timestamp rollover.
    def timestamp_difference_func (first: int, second: int) -> (float):
        difference = (first - second + half_range) % timestamp_range - half_range
        return difference / fraction_scale

    # Build the 48-byte NTPv4 client request.
    request_packet = bytearray(48)
    request_packet[0] = 0x23

    # Create a temporary IPv4 UDP socket.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:

        # Set the timeout.
        sock.settimeout(ntp_timeout)
        sock.connect((ntp_server, 123))

        # Record when the request is sent and when the reply arrives.
        sent_time = time.time_ns()
        sent_timestamp = (sent_time * fraction_scale // 1_000_000_000+ ntp_epoch_delta * fraction_scale) % timestamp_range
        struct.pack_into("!Q", request_packet, 40, sent_timestamp)
        sock.send(request_packet)
        response_packet = sock.recv(4096)
        received_time = time.time_ns()

    # Check that the response contains a complete NTP header.
    if (len(response_packet) < 48):

        # Raise an error.
        raise ValueError("Incomplete NTP response")

    # Check that the server returned a synchronized NTPv4 reply.
    flags, stratum = response_packet[0], response_packet[1]
    if ((flags >> 6) == 3 or (flags & 0x3F) != 0x24 or not 1 <= stratum <= 15):

        # Raise an error.
        raise ValueError("Invalid or unsynchronized NTP response")

    # Check that the server echoed this request's timestamp and supplied its own.
    origin_timestamp, server_received, server_sent = struct.unpack_from("!QQQ", response_packet, 24)
    if (origin_timestamp != sent_timestamp or server_received == 0 or server_sent == 0):

        # Raise an error.
        raise ValueError("Invalid NTP response timestamps")

    # Calculate the clock offset and apply it to the time the reply arrived.
    received_timestamp = sent_timestamp + (received_time - sent_time) * fraction_scale // 1_000_000_000
    clockOffset = (timestamp_difference_func(server_received, sent_timestamp)+ timestamp_difference_func(server_sent, received_timestamp)) / 2

    # Return the time with the offset.
    return received_time / 1_000_000_000 + clockOffset