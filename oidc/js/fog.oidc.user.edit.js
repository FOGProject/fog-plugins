(function($) {
    // The Sign-in Link Requests tab this plugin injects onto the user edit
    // page. The tab exists only while a request is open, so the page is
    // loaded again after an answer.
    var confirmButton = $('#oidcLinkApproveConfirm');

    function send(button, answer) {
        var data = {request: button.data('request')};
        data[answer] = 1;
        button.prop('disabled', true);
        $.apiCall(button.attr('method'), button.attr('action'), data, function(err) {
            button.prop('disabled', false);
            $('#oidcLinkApproveModal').modal('hide');
            if (!err) {
                // The message stays readable for a moment.
                setTimeout(function() {
                    window.location.reload();
                }, 1500);
            }
        });
    }

    $('.oidc-link-approve').on('click', function() {
        confirmButton.data('request', $(this).data('request'));
        $('#oidcLinkApproveModal').modal('show');
    });
    confirmButton.on('click', function() {
        send($(this), 'approvelink');
    });
    $('.oidc-link-dismiss').on('click', function() {
        send($(this), 'dismisslink');
    });
})(jQuery);
