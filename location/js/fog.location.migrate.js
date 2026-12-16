/**
 * Location -> scope migration helper (sub=migrate).
 *
 * The page lists one proposed site scope per location and network. This file
 * keeps a row honest when the prefix changes, and posts the chosen rows to
 * sub=migrate. $.apiCall sends the POST through the shared CSRF handling and
 * raises the toast from the answer; the server re-validates every row, so
 * nothing here is trusted.
 */
(function($) {
    var NAME_MAX = 64;

    // The network address of an IPv4 base for a prefix: the host bits go.
    function maskNetwork(base, prefix) {
        var o = base.split('.').map(Number),
            ip = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0,
            mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0,
            net = (ip & mask) >>> 0;
        return [net >>> 24, (net >>> 16) & 255, (net >>> 8) & 255, net & 255]
            .join('.');
    }

    $(function() {
        var table = $('#location-migrate-table'),
            send = $('#migrate-send');

        // A new prefix moves the network to that prefix's network address.
        // A name nobody edited follows it; an edited name stays.
        table.on('input change', '.migrate-prefix', function() {
            var tr = $(this).closest('tr'),
                prefix = parseInt(this.value, 10),
                nameInput = tr.find('.migrate-name');
            if (tr.data('family') !== 'v4' || isNaN(prefix)
                || prefix < 8 || prefix > 30) {
                return;
            }
            var network = maskNetwork(String(tr.data('base')), prefix),
                suffix = ' ' + network + '/' + prefix,
                auto = nameInput.val() === tr.attr('data-auto-name'),
                name = String(tr.data('location'))
                    .slice(0, Math.max(0, NAME_MAX - suffix.length)).trimEnd()
                    + suffix;
            tr.find('.migrate-network').text(network);
            if (auto) {
                nameInput.val(name);
                tr.attr('data-auto-name', name);
            }
        });

        send.on('click', function() {
            var picked = table.find('.migrate-pick:checked:not(:disabled)')
                .closest('tr');
            if (picked.length < 1) {
                return;
            }
            var rows = picked.map(function() {
                var tr = $(this);
                return {
                    locationID: String(tr.data('location-id')),
                    name: tr.find('.migrate-name').val(),
                    network: tr.find('.migrate-network').text(),
                    prefix: tr.find('.migrate-prefix').val(),
                    family: String(tr.data('family')),
                    // Unchecked: the hosts of this network keep the location.
                    moveHosts: tr.find('.migrate-move').is(':checked') ? '1' : '0'
                };
            }).get();
            send.prop('disabled', true);
            $.apiCall('POST', table.data('url'), {rows: rows}, function(err, data) {
                send.prop('disabled', false);
                var results = data && data.results ? data.results : [];
                picked.each(function(i) {
                    var tr = $(this),
                        res = results[i];
                    if (!res) {
                        return;
                    }
                    if (res.id > 0) {
                        // Created: lock the row so a second click cannot
                        // post it again.
                        // "#id" plus the hosts taken off the location, e.g.
                        // "#12 (-12)"; the server's toast says it in words.
                        tr.find('.migrate-status').text(
                            '#' + res.id + (res.moved > 0 ? ' (-' + res.moved + ')' : '')
                        );
                        tr.find('input').prop('disabled', true);
                        tr.find('.migrate-pick').prop('checked', false);
                    } else {
                        tr.find('.migrate-status').text(res.error);
                    }
                });
            });
        });
    });
})(jQuery);
