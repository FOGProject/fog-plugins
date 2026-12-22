(function($) {
    // The Identity Provider Links tab this plugin injects onto the user edit
    // page. The page is loaded again after an unlink, because the tab goes
    // with the last identity.
    var modal = $('#oidcLinkUnlinkModal');
    var confirmButton = $('#oidcLinkUnlinkConfirm');

    $('.oidc-link-unlink').on('click', function() {
        confirmButton.data('linkid', $(this).data('linkid'));
        modal.modal('show');
    });
    confirmButton.on('click', function() {
        var data = {linkid: confirmButton.data('linkid'), unlinkidentity: 1};
        confirmButton.prop('disabled', true);
        $.apiCall(confirmButton.attr('method'), confirmButton.attr('action'), data, function(err) {
            confirmButton.prop('disabled', false);
            modal.modal('hide');
            if (!err) {
                // The message stays readable for a moment.
                setTimeout(function() {
                    window.location.reload();
                }, 1500);
            }
        });
    });
})(jQuery);
