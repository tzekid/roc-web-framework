SELECT roc_transform('Normalize@598498bdffe150319946ab7328c5eedc1fe675a70cd82dd5dcf884d4e379ec04',
  'SELECT json_object(''id'',id,''value'',label) FROM item ORDER BY id',
  'UPDATE item SET label=json_extract(?1,''$.value'') WHERE id=json_extract(?1,''$.id'')');
