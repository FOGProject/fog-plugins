(function($) {
    $.registerListPage({
        order: [
            [0, 'asc']
        ],
        columns: [
            {data: 'mainlink'},
            {data: 'access'},
            {data: 'kernelArgs'}
        ],
        rowId: 'id',
        columnDefs: [
            {
                responsivePriority: -1,
                targets: 0
            }
        ],
        // The node is 'tasktypeedit' (#108).
        noun: 'task type'
    });
})(jQuery);
