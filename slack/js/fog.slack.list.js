(function($) {
    $.registerListPage({
        columns: [
            {data: 'id'},
            {data: 'user'},
            {data: 'name'}
        ],
        // The node is 'slack' (#108).
        noun: 'Slack account'
    });
})(jQuery);
